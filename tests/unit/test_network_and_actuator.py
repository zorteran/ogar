"""Stage 2: Arkime connector (mocked viewer API), guarded network service, pivot, actuator."""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import select

from ogar.actuator.service import ActionError, Actuator
from ogar.agents.deps import Deps
from ogar.agents.worker_tools import PivotArgs, WorkerContext, build_worker_tools
from ogar.analytics.community_id import community_id_v1
from ogar.backends.arkime import ArkimeBackend
from ogar.backends.arkime.actuator import ArkimeWriter
from ogar.backends.arkime.client import READ_ALLOWLIST, WRITE_ALLOWLIST, check_request
from ogar.backends.base import BackendError, WriteBlockedError
from ogar.backends.memory import MemoryNetworkBackend
from ogar.config import ArkimeConfig, Settings
from ogar.db.models import ActionRequestRow, AuditLogRow, EvidenceObjectRow, QueryLedgerRow
from ogar.db.session import SessionFactory
from ogar.domain.models import Actor, Limits, Operation, QueryContext, TimeRange
from ogar.evidence.store import FilesystemEvidenceStore
from ogar.graphs.kinds import Traffic
from ogar.hunt.service import short
from ogar.services.network import NetworkService
from ogar.services.query import QueryStatus
from tests.conftest import ANALYST, T0, make_scope

WINDOW = TimeRange(start=T0, end=T0 + timedelta(hours=1))
CID = community_id_v1("10.0.0.77", "203.0.113.99", 50000, 443, "tcp")


def test_community_id_matches_reference_vectors() -> None:
    # value computed by Zeek 7 for the same flow in the lab PCAP
    assert (
        community_id_v1("10.10.1.23", "203.0.113.7", 40000, 80, "tcp")
        == "1:MeXBolspCnXbHGzqIJYAYFOwQkA="
    )
    assert (
        community_id_v1("203.0.113.7", "10.10.1.23", 80, 40000, 6)
        == "1:MeXBolspCnXbHGzqIJYAYFOwQkA="
    )
    # vectors from the Community ID specification
    assert (
        community_id_v1("128.232.110.120", "66.35.250.204", 34855, 80, "tcp")
        == "1:LQU9qZlK+B5F3KDmev6m5PMibrg="
    )
    assert (
        community_id_v1("192.168.1.52", "8.8.8.8", 54585, 53, "udp")
        == "1:d/FP5EW3wiY1vCndhwleRRKHowQ="
    )


# ------------------------------------------------------------------ Arkime client


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("DELETE", "/api/sessions"),
        ("POST", "/api/sessions/removetags"),
        ("POST", "/api/delete"),
        ("POST", "/api/user"),
        ("POST", "/api/users/min"),
        ("POST", "/api/esadmin/set"),
        ("GET", "/api/users"),
        ("POST", "/api/sessions/addtags/../../api/user"),
        ("PUT", "/api/hunt/abc/pause"),
        ("DELETE", "/api/hunt/abc"),
    ],
)
def test_arkime_hard_denylist_applies_even_to_the_write_client(method: str, path: str) -> None:
    for allowlist in (READ_ALLOWLIST, WRITE_ALLOWLIST):
        with pytest.raises(WriteBlockedError):
            check_request(method, path, allowlist)


def test_arkime_read_client_cannot_write_at_all() -> None:
    for path in ("/api/sessions/addtags", "/api/hunt"):
        with pytest.raises(WriteBlockedError):
            check_request("POST", path, READ_ALLOWLIST)
        check_request("POST", path, WRITE_ALLOWLIST)


class Viewer:
    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        if path == "/api/fields":
            return httpx.Response(
                200,
                json={
                    "ip.dst": {"exp": "ip.dst", "dbField": "destination.ip", "type": "ip"},
                    "communityId": {
                        "exp": "communityId",
                        "dbField": "network.community_id",
                        "type": "termfield",
                    },
                    "host.http": {
                        "exp": "host.http",
                        "dbField": "http.host",
                        "type": "lotermfield",
                    },
                    "junk": "not a field",
                },
            )
        if path == "/api/hunt":
            if not request.headers.get("x-arkime-cookie", "").startswith("{"):
                return httpx.Response(500, json={"success": False, "text": "Missing token"})
            return httpx.Response(200, json={"success": True, "hunt": {"id": "h1"}})
        if path == "/api/hunts":
            return httpx.Response(
                200,
                json={
                    "data": [
                        {"id": "h1", "name": "n", "status": "finished", "matchedSessions": 2},
                        {"id": "h2", "status": "queued", "secret": "x"},
                    ]
                },
            )
        if path == "/api/sessions":
            return httpx.Response(
                200,
                headers={"set-cookie": "ARKIME-COOKIE=%7B%22iv%22%3A%221%22%7D; Path=/"},
                json={
                    "data": [
                        {
                            "id": "3@abc",
                            "node": "arkime01",
                            "firstPacket": int(T0.timestamp() * 1000),
                            "source": {"ip": "10.0.0.77", "port": 50000, "geo": {}},
                            "destination": {"ip": "203.0.113.99", "port": 443},
                            "network": {"bytes": 784, "community_id": CID},
                            "http": {"host": ["evil.test"]},
                            "fileId": [],
                        }
                    ]
                },
            )
        if path == "/api/unique":
            return httpx.Response(200, text="a.test, 3\nb, with comma.test, 12\n\n")
        if path.startswith("/api/session/raw/"):
            return httpx.Response(200, content=b"GET / HTTP/1.1\r\nHost: evil.test\r\n\r\n")
        if path == "/api/sessions/pcap/sessions.pcap":
            return httpx.Response(200, content=b"\xd4\xc3\xb2\xa1" + b"\0" * 996)
        if path == "/api/sessions/addtags":
            return httpx.Response(200, json={"success": True, "text": "Tags added successfully"})
        return httpx.Response(404, text="nope")


def _arkime(viewer: Viewer, **over: Any) -> ArkimeBackend:
    cfg = ArkimeConfig(
        url="https://arkime.test:8005", auth="basic", username="u", password="p", **over
    )  # type: ignore[arg-type]
    return ArkimeBackend(cfg, transport=httpx.MockTransport(viewer))


async def test_arkime_backend_discovers_fields_and_shapes_requests() -> None:
    viewer = Viewer()
    backend = _arkime(viewer)
    fields = await backend.fields()
    assert set(fields) == {"ip.dst", "communityId", "host.http"}  # from the API, not hard-coded
    assert (await backend.capabilities()).community_id is True
    assert await backend.community_id_expression() == "communityId"

    sessions = await backend.sessions("ip.dst == 203.0.113.99", WINDOW, ["host.http"], limit=5)
    request = viewer.requests[-1]
    assert request.method == "GET" and request.headers["authorization"].startswith("Basic ")
    params = dict(request.url.params)
    assert params["expression"] == "ip.dst == 203.0.113.99" and params["length"] == "5"
    assert params["startTime"] == str(int(T0.timestamp())) and "http.host" in params["fields"]
    (sess,) = sessions
    assert (sess.node, sess.id) == ("arkime01", "3@abc")
    assert sess.fields["network.community_id"] == CID and sess.fields["http.host"] == ["evil.test"]
    assert "source.geo" not in sess.fields  # empty objects dropped

    values = await backend.unique("host.http", "", WINDOW, limit=10)
    assert [(v.value, v.count) for v in values] == [("b, with comma.test", 12), ("a.test", 3)]
    assert (await backend.payload_preview("arkime01", "3@abc", 5)) == b"GET /"
    assert len(await backend.export_pcap("arkime01", ["3@abc"], max_bytes=2000)) == 1000
    with pytest.raises(BackendError, match="exceeds the limit"):
        await backend.export_pcap("arkime01", ["3@abc"], max_bytes=10)
    with pytest.raises(BackendError, match="sessions exceed"):
        await _arkime(viewer, max_pcap_sessions=1).export_pcap("n", ["a", "b"], 10_000)
    link = backend.deep_link("communityId == x", WINDOW)
    assert link is not None and link.startswith("https://arkime.test:8005/sessions?startTime=")
    assert {r.method for r in viewer.requests} == {"GET"}


async def test_arkime_hunt_sends_viewer_token_and_status_is_readable() -> None:
    viewer = Viewer()
    cfg = ArkimeConfig(url="https://arkime.test:8005", auth="none")
    writer = ArkimeWriter(cfg, transport=httpx.MockTransport(viewer))
    result = await writer.create_hunt(
        name="n", expression="ip.dst == 1.2.3.4", search="x", time_range=WINDOW, total=3
    )
    assert result["hunt"]["id"] == "h1"
    post = viewer.requests[-1]
    assert post.headers["x-arkime-cookie"] == '{"iv":"1"}'  # decoded, as the UI sends it
    assert {r.method for r in viewer.requests} == {"GET", "POST"}
    with pytest.raises(WriteBlockedError):
        await writer._http.request("POST", "/api/hunt/h1/removefromsessions")
    hunts = await _arkime(viewer).hunts()
    assert [h["id"] for h in hunts] == ["h1", "h2"] and "secret" not in hunts[1]
    assert hunts[0]["matchedSessions"] == 2


async def test_arkime_writer_only_knows_tags_and_hunts() -> None:
    viewer = Viewer()
    cfg = ArkimeConfig(url="https://arkime.test:8005", auth="none")
    writer = ArkimeWriter(cfg, transport=httpx.MockTransport(viewer))
    result = await writer.add_tags(["3@abc"], ["ogar-mission-1"])
    assert result["success"] is True
    sent = viewer.requests[-1]
    assert (sent.method, sent.url.path) == ("POST", "/api/sessions/addtags")
    assert b"ogar-mission-1" in sent.content
    with pytest.raises(WriteBlockedError):
        await writer._http.request("POST", "/api/sessions/removetags")
    with pytest.raises(WriteBlockedError):
        await writer._http.request("GET", "/api/sessions")


# ------------------------------------------------------------------ guarded network service


def _memory_net() -> MemoryNetworkBackend:
    return MemoryNetworkBackend(
        [
            {
                "node": "arkime01",
                "id": f"s{i}",
                "firstPacket": T0 + timedelta(minutes=i),
                "communityId": CID if i == 0 else f"1:other{i}",
                "ip.dst": "203.0.113.99",
                "payload": b"GET /checkin HTTP/1.1\r\n",
            }
            for i in range(3)
        ]
    )


@pytest.fixture
def net(sessions: SessionFactory, evidence_store: FilesystemEvidenceStore) -> NetworkService:
    return NetworkService(sessions, _memory_net(), evidence_store)


async def test_network_service_guards_ledgers_and_stores_evidence(
    net: NetworkService, ctx: QueryContext, sessions: SessionFactory
) -> None:
    ok = await net.sessions(ctx, f"communityId == {CID}")
    assert ok.ok and len(ok.sessions) == 1 and ok.evidence_ref
    bad_field = await net.sessions(ctx, "ip.dts == 203.0.113.99")
    assert bad_field.status is QueryStatus.REJECTED_VALIDATION and "ip.dst" in (
        bad_field.reason or ""
    )
    outside = await net.sessions(
        ctx, "", time_range=TimeRange(start=T0 - timedelta(days=90), end=T0)
    )
    assert outside.status is QueryStatus.REJECTED_SCOPE
    pcap = await net.export_pcap(ctx, "arkime01", ["s0", "s1"])
    assert pcap.ok and pcap.payload is not None and pcap.evidence_ref
    too_big = await net.export_pcap(ctx, "arkime01", ["s0", "s1"], max_bytes=5)
    assert too_big.status is QueryStatus.ERROR
    preview = await net.payload_preview(ctx, "arkime01", "s0", max_bytes=3)
    assert preview.payload == b"GET"
    uniq = await net.unique(ctx, "ip.dst", "")
    assert [(v.value, v.count) for v in uniq.unique] == [("203.0.113.99", 3)]
    async with sessions() as session:
        rows = (await session.execute(select(QueryLedgerRow))).scalars().all()
        assert [r.status for r in rows] == [
            "ok", "rejected_validation", "rejected_scope", "ok", "error", "ok", "ok",
        ]  # fmt: skip
        assert {r.backend for r in rows} == {"memory-net"} and {r.language for r in rows} == {
            "arkime"
        }
        media = {e.media_type for e in (await session.execute(select(EvidenceObjectRow))).scalars()}
    assert "application/vnd.tcpdump.pcap" in media


async def test_scope_sensors_restrict_arkime_nodes(
    sessions: SessionFactory, evidence_store: FilesystemEvidenceStore, operation: Operation
) -> None:
    net = NetworkService(sessions, _memory_net(), evidence_store)
    scoped = operation.model_copy(update={"scope": make_scope(sensors=["arkime02"])})
    assert net._scoped(QueryContext(operation=scoped, actor=ANALYST), "ip.dst == 1.2.3.4") == (
        "(ip.dst == 1.2.3.4) && (node == arkime02)"
    )


async def test_hunt_status_is_ledgered_and_filtered(
    net: NetworkService, ctx: QueryContext, sessions: SessionFactory
) -> None:
    unsupported = await net.hunt_status(ctx)
    assert unsupported.status is QueryStatus.ERROR  # memory backend has no packet-search jobs

    async def hunts() -> list[dict[str, Any]]:
        return [{"id": "h1", "matchedSessions": 2}, {"id": "h2"}]

    net.backend.hunts = hunts  # type: ignore[attr-defined]
    one = await net.hunt_status(ctx, "h1")
    assert one.ok and one.hunts == [{"id": "h1", "matchedSessions": 2}] and one.evidence_ref
    async with sessions() as session:
        rows = (await session.execute(select(QueryLedgerRow))).scalars().all()
    assert [r.query_text for r in rows] == ["hunt status: all", "hunt status: h1"]


# ------------------------------------------------------------------ pivot: network <-> host


async def test_pivot_links_logs_sessions_pcap_and_process(
    deps: Deps, operation: Operation, sessions: SessionFactory, tmp_path: Any
) -> None:
    backend = deps.query.backend_of("default")  # the memory SIEM backend of the fixture
    backend.indices["logs-endpoint.events.network-default"] = [  # type: ignore[attr-defined]
        {
            "@timestamp": T0.isoformat(),
            "event.dataset": "endpoint.events.network",
            "host.name": "ws-07",
            "process.name": "updater.exe",
            "process.pid": 4242,
            "process.entity_id": "ws-07-abc",
            "user.name": "p.zielinski",
            "network.community_id": CID,
            "source.ip": "10.0.0.77",
            "destination.ip": "203.0.113.99",
        }
    ]
    backend.indices["logs-zeek.connection-default"].append(  # type: ignore[attr-defined]
        {
            "@timestamp": T0.isoformat(),
            "event.dataset": "zeek.connection",
            "source.ip": "10.0.0.77",
            "destination.ip": "203.0.113.99",
            "network.community_id": CID,
        }
    )
    deps.net = NetworkService(sessions, _memory_net(), FilesystemEvidenceStore(tmp_path / "net"))
    mission = await deps.hunt.create_mission(
        operation, title="t", input_text="alert", actor=ANALYST
    )
    hyp_id, _ = await deps.hunt.add_hypothesis(
        mission.id, statement="alert is a true positive", technique_ids=[],
        data_sources=["zeek.connection"], traffic=Traffic(), actor=ANALYST,
    )  # fmt: skip
    intent_id = await deps.hunt.add_intent(
        mission.id,
        hypothesis_ref=short(hyp_id),
        description="pivot",
        profile="network",
        actor=ANALYST,
    )
    roomy = operation.model_copy(
        update={"scope": make_scope(limits=Limits(max_queries_per_intent=20))}
    )
    ctx = WorkerContext(deps, roomy, mission.id, intent_id)
    tools = {t.name: t for t in build_worker_tools(ctx, "network")}
    assert "pivot_community_id" in tools and "arkime_sessions" not in tools
    assert "arkime_sessions" in {t.name for t in build_worker_tools(ctx, "pcap")}

    out = await tools["pivot_community_id"].handler(PivotArgs(community_id=CID))
    assert "zeek.connection: 1 event(s)" in out and "endpoint.events.network: 1 event(s)" in out
    assert "host=ws-07 process=updater.exe pid=4242" in out
    assert "Arkime sessions: 1" in out and "PCAP stored sha256" in out
    ledger = out.split("ledger_id: ")[1][:8]

    obs_id = await deps.hunt.record_observation(
        mission.id, intent_id=intent_id, text="flow belongs to updater.exe", ledger_ref=ledger,
        stance="supports", actor=ctx.actor, net_session_refs=ctx.net_refs[ledger],
    )  # fmt: skip
    snap = await deps.hunt.snapshot(mission.id)
    (obs,) = [o for o in snap.of("observation") if o.id == obs_id]
    (ref,) = obs.props["net_session_refs"]
    assert (
        ref["community_id"] == CID and ref["arkime_id"] == "s0" and ref["arkime_node"] == "arkime01"
    )
    assert ref["pcap_evidence_ref"] and len(ref["pcap_evidence_ref"]) == 64

    # 5-tuple fallback when no community id is known
    out2 = await tools["pivot_community_id"].handler(
        PivotArgs(
            source_ip="10.0.0.77",
            source_port=50000,
            destination_ip="203.0.113.99",
            destination_port=443,
        )
    )
    assert CID in out2


# ------------------------------------------------------------------ actuator


async def test_actuator_requires_scope_permission_and_human_approval(
    sessions: SessionFactory, operation: Operation
) -> None:
    executed: list[dict[str, Any]] = []

    async def tag(settings: Settings, op: Operation, params: dict[str, Any]) -> dict[str, Any]:
        executed.append(params)
        return {"success": True}

    async def boom(settings: Settings, op: Operation, params: dict[str, Any]) -> dict[str, Any]:
        raise RuntimeError("arkime unreachable")

    actuator = Actuator(sessions, Settings())
    actuator.register("arkime.tag_sessions", tag)
    actuator.register("arkime.hunt", boom)
    agent = Actor(type="agent", id="worker:1")

    with pytest.raises(ActionError, match="not allowed in operation"):
        await actuator.request(
            operation, kind="arkime.tag_sessions", summary="s", params={}, actor=agent
        )
    allowed = operation.model_copy(
        update={"scope": make_scope(allowed_actions=["arkime.tag_sessions", "arkime.hunt"])}
    )
    with pytest.raises(ActionError, match="unknown action kind"):
        await actuator.request(
            allowed, kind="kibana.delete_everything", summary="s", params={}, actor=agent
        )

    row = await actuator.request(
        allowed,
        kind="arkime.tag_sessions",
        summary="tag 1 session",
        params={"session_ids": ["s0"]},
        actor=agent,
    )
    assert row.status == "pending" and executed == []  # nothing runs on request
    with pytest.raises(ActionError, match="only a human"):
        await actuator.decide(allowed, row.id, approve=True, actor=agent)
    assert executed == []
    with pytest.raises(ActionError, match="not found"):
        await actuator.decide(allowed, uuid.uuid4(), approve=True, actor=ANALYST)

    done = await actuator.decide(allowed, row.id, approve=True, actor=ANALYST)
    assert done.status == "executed" and executed == [{"session_ids": ["s0"]}]
    assert done.decided_by == "human:tester" and done.result == {"success": True}
    with pytest.raises(ActionError, match="already executed"):
        await actuator.decide(allowed, row.id, approve=True, actor=ANALYST)

    rejected = await actuator.request(
        allowed, kind="arkime.tag_sessions", summary="s", params={}, actor=agent
    )
    assert (
        await actuator.decide(allowed, rejected.id, approve=False, actor=ANALYST)
    ).status == "rejected"
    failing = await actuator.request(
        allowed, kind="arkime.hunt", summary="s", params={}, actor=agent
    )
    failed = await actuator.decide(allowed, failing.id, approve=True, actor=ANALYST)
    assert failed.status == "failed" and "arkime unreachable" in (failed.result or {})["error"]
    assert len(executed) == 1

    async with sessions() as session:
        actions = [
            a.action
            for a in (await session.execute(select(AuditLogRow))).scalars()
            if a.action.startswith("action.")
        ]
        assert (await session.execute(select(ActionRequestRow))).scalars().all()
    assert actions == [
        "action.blocked", "action.blocked", "action.requested", "action.approved", "action.executed",
        "action.requested", "action.rejected", "action.requested", "action.approved", "action.failed",
    ]  # fmt: skip
    assert [r.status for r in await actuator.list(operation.id)] == [
        "executed",
        "rejected",
        "failed",
    ]


async def test_an_instance_not_serving_the_environment_leaves_the_action_pending(
    sessions: SessionFactory, operation: Operation
) -> None:
    """Two instances with different configurations may share a database. An approval given
    on the one that does not serve the operation's environment is refused, not executed with
    the wrong allowlists - and the request stays pending."""
    ran: list[str] = []

    async def tag(settings: Settings, op: Operation, params: dict[str, Any]) -> dict[str, Any]:
        ran.append("x")
        return {"success": True}

    here = Actuator(sessions, Settings())
    here.register("arkime.tag_sessions", tag)
    allowed = operation.model_copy(
        update={"scope": make_scope(allowed_actions=["arkime.tag_sessions"])}
    )
    row = await here.request(
        allowed, kind="arkime.tag_sessions", summary="s", params={}, actor=ANALYST
    )
    elsewhere = allowed.model_copy(update={"environment": "another-site"})
    with pytest.raises(ActionError, match="not configured for environment") as refused:
        await here.decide(elsewhere, row.id, approve=True, actor=ANALYST)
    assert refused.value.code == "environment_not_configured" and ran == []
    with pytest.raises(ActionError, match="not configured for environment"):
        await here.request(
            elsewhere, kind="arkime.tag_sessions", summary="s", params={}, actor=ANALYST
        )
    async with sessions() as session:
        again = await session.get(type(row), row.id)
        assert again is not None and again.status == "pending"
    lead = Actor(type="human", id="lead")  # four-eyes: not the person who requested it
    done = await here.decide(allowed, row.id, approve=True, actor=lead)
    assert done.status == "executed" and ran == ["x"]
