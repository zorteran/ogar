"""Read-only endpoints added for the web UI: session, summary, filters, artefacts, reports."""

from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest

from ogar.agents import roles
from ogar.agents.deps import Deps
from ogar.agents.engine import run_mission
from ogar.api import app as api_module
from ogar.api.app import _safe_link, app
from ogar.domain.models import Operation
from ogar.services import auth
from tests.conftest import ANALYST
from tests.helpers import scripted_team

MISSING = "00000000-0000-4000-8000-000000000000"


@pytest.fixture
async def client(deps: Deps) -> AsyncIterator[httpx.AsyncClient]:
    app.state.deps = deps
    app.state.tasks = set()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://ogar.test"
    ) as http:
        yield http


async def _closed_mission(client: httpx.AsyncClient, deps: Deps, operation: Operation) -> str:
    deps.llm = scripted_team()
    deps.settings.engine.planner_debounce_s = 0.0
    created = await client.post(
        f"/api/operations/{operation.id}/missions",
        json={"input_text": "Look for C2 beaconing", "start": False},
    )
    mission_id: str = created.json()["id"]
    await roles.run_intake(deps, operation, uuid.UUID(mission_id))
    await run_mission(deps, operation, uuid.UUID(mission_id))
    return mission_id


def test_deep_links_never_carry_credentials() -> None:
    assert _safe_link("https://kibana.example/app/discover#/?_a=x") is not None
    assert _safe_link("https://user:secret@kibana.example/app") is None
    assert _safe_link("https://user@kibana.example/app") is None
    assert _safe_link("javascript:alert(1)") is None
    assert _safe_link(None) is None


async def test_session_reports_role_and_instance_settings(
    client: httpx.AsyncClient, deps: Deps
) -> None:
    info = (await client.get("/api/session", headers={"X-Ogar-User": "anna"})).json()
    assert info["actor"] == "human:anna" and info["role"] == "admin" and info["auth"] == "none"
    assert info["language"] in ("pl", "en") and info["classification"]["default"]
    assert "token" not in json.dumps(info).lower() and "key" not in json.dumps(info).lower()

    deps.settings.api.auth = "token"
    try:
        async with deps.sessions() as session, session.begin():
            token = await auth.create_token(session, name="wiktor", role="viewer", actor=ANALYST)
        assert (await client.get("/api/session")).status_code == 401
        info = (
            await client.get("/api/session", headers={"Authorization": f"Bearer {token}"})
        ).json()
        assert info["actor"] == "human:wiktor" and info["role"] == "viewer"
    finally:
        deps.settings.api.auth = "none"


async def test_summary_and_hunt_nodes_follow_the_hunt_graph(
    client: httpx.AsyncClient, deps: Deps, operation: Operation
) -> None:
    empty = (await client.get(f"/api/operations/{operation.id}/summary")).json()
    assert empty["missions"] == {} and empty["findings"] == {} and empty["per_mission"] == {}
    assert empty["classification"] == "JAWNE"

    mission_id = await _closed_mission(client, deps, operation)
    summary = (await client.get(f"/api/operations/{operation.id}/summary")).json()
    assert summary["missions"] == {"closed": 1}
    assert sum(summary["findings"].values()) >= 1 and sum(summary["gaps"].values()) >= 1
    assert sum(summary["hypotheses"].values()) >= 1 and summary["ledger"].get("ok", 0) >= 1
    assert summary["tokens"]["prompt"] > 0
    mine = summary["per_mission"][mission_id]
    assert mine["findings"] == summary["findings"] and mine["gaps"] == summary["gaps"]

    findings = (
        await client.get(f"/api/operations/{operation.id}/hunt-nodes", params={"kind": "finding"})
    ).json()
    assert findings and findings[0]["mission_id"] == mission_id
    assert findings[0]["classification"] == "JAWNE" and findings[0]["props"]["observation_ids"]
    gaps = (
        await client.get(f"/api/operations/{operation.id}/hunt-nodes", params={"kind": "gap"})
    ).json()
    assert gaps and all(g["kind"] == "gap" for g in gaps)
    bad = await client.get(f"/api/operations/{operation.id}/hunt-nodes", params={"kind": "sensor"})
    assert bad.status_code == 422

    events = (await client.get(f"/api/operations/{operation.id}/events?limit=5")).json()
    assert 0 < len(events) <= 5 and events[0]["id"] > events[-1]["id"]
    newer = (
        await client.get(f"/api/operations/{operation.id}/events?after={events[0]['id']}")
    ).json()
    assert newer == []


async def test_ledger_filters_and_single_row(
    client: httpx.AsyncClient, deps: Deps, operation: Operation
) -> None:
    mission_id = await _closed_mission(client, deps, operation)
    base = f"/api/operations/{operation.id}/ledger"
    rows = (await client.get(base)).json()
    assert rows and {"ref", "source", "deep_link", "classification"} <= rows[0].keys()
    assert all(r["source"] for r in rows)  # the primary source is named, never null
    ok = (await client.get(base, params={"status": "ok"})).json()
    assert ok and all(r["status"] == "ok" for r in ok)
    assert (await client.get(base, params={"status": "rejected"})).json() == [
        r for r in rows if r["status"].startswith("rejected")
    ]
    assert (await client.get(base, params={"incomplete": "true"})).json() == []
    assert (await client.get(base, params={"mission_id": MISSING})).json() == []
    of_mission = (await client.get(base, params={"mission_id": mission_id})).json()
    assert of_mission == [r for r in rows if r["mission_id"] == mission_id] and of_mission
    assert (await client.get(base, params={"source": rows[0]["source"]})).json() == rows
    assert (await client.get(base, params={"source": "nowhere"})).json() == []
    assert (await client.get(base, params={"q": "no-such-text-%_"})).json() == []
    assert (await client.get(base, params={"before": rows[-1]["created_at"]})).json() == []
    assert (await client.get(base, params={"limit": 0})).status_code == 422

    one = (await client.get(f"/api/ledger/{ok[0]['id']}")).json()
    assert one["id"] == ok[0]["id"] and one["evidence_ref"] == ok[0]["evidence_ref"]
    assert (await client.get(f"/api/ledger/{MISSING}")).status_code == 404
    per_mission = (await client.get(f"/api/missions/{mission_id}/ledger")).json()
    assert {r["id"] for r in per_mission} == {r["id"] for r in of_mission}
    assert all("deep_link" in r for r in per_mission)


async def test_environment_read_models(
    client: httpx.AsyncClient, deps: Deps, operation: Operation
) -> None:
    inventory = (await client.get(f"/api/operations/{operation.id}/inventory")).json()
    assert inventory["inventory"] is None and inventory["classification"] == "JAWNE"
    assert all(s["inventoried"] is None for s in inventory["sources"])

    intel = (await client.get(f"/api/operations/{operation.id}/intel")).json()
    assert intel["focus"] is None and intel["reports"] == [] and intel["ioc_total"] == 0
    assert (await client.get(f"/api/operations/{operation.id}/schedules")).json() == []

    layers = (await client.get(f"/api/operations/{operation.id}/coverage/layers")).json()
    assert len(layers) == 4 and all("techniques" in layer for layer in layers.values())
    limited = (
        await client.get(
            f"/api/operations/{operation.id}/coverage",
            params={"all_techniques": "true", "limit": 2},
        )
    ).json()
    assert len(limited) <= 2

    for path in ("summary", "inventory", "intel", "schedules", "events", "coverage/layers"):
        assert (await client.get(f"/api/operations/{MISSING}/{path}")).status_code == 404


async def test_mission_diff_needs_an_earlier_run(
    client: httpx.AsyncClient, deps: Deps, operation: Operation
) -> None:
    mission_id = await _closed_mission(client, deps, operation)
    assert (await client.get(f"/api/missions/{mission_id}/diff")).status_code == 404
    same = (await client.get(f"/api/missions/{mission_id}/diff?against={mission_id}")).json()
    assert same["changed"] is False and same["new_findings"] == [] and same["still_present"]
    assert same["classification"] == "JAWNE"
    assert (
        await client.get(f"/api/missions/{mission_id}/diff?against={MISSING}")
    ).status_code == 404


async def test_artifact_is_text_only(client: httpx.AsyncClient, deps: Deps) -> None:
    sha, _ = deps.query.store.put(b"title: Rule\ndetection: {}\n")
    text = await client.get(f"/api/artifacts/{sha}")
    assert text.status_code == 200 and text.text.startswith("title: Rule")
    binary, _ = deps.query.store.put(b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00\xff\xfe")
    assert (await client.get(f"/api/artifacts/{binary}")).status_code == 415
    assert (await client.get("/api/artifacts/" + "0" * 64)).status_code == 404
    assert (await client.get("/api/artifacts/..%2f..%2fetc%2fpasswd")).status_code == 404


async def test_operation_report_is_built_on_demand_for_analysts(
    client: httpx.AsyncClient, deps: Deps, operation: Operation
) -> None:
    await _closed_mission(client, deps, operation)
    deps.llm = scripted_team()
    sitrep = await client.get(f"/api/operations/{operation.id}/reports/sitrep")
    assert sitrep.status_code == 200 and operation.name in sitrep.text
    assert (await client.get(f"/api/operations/{operation.id}/reports/nope")).status_code == 404

    deps.settings.api.auth = "token"
    try:
        async with deps.sessions() as session, session.begin():
            token = await auth.create_token(session, name="viewer-1", role="viewer", actor=ANALYST)
        denied = await client.get(
            f"/api/operations/{operation.id}/reports/sitrep",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert denied.status_code == 403
    finally:
        deps.settings.api.auth = "none"


async def test_eval_results_come_from_files(
    client: httpx.AsyncClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(api_module, "EVALS_DIR", tmp_path)
    monkeypatch.setattr(api_module, "EVALS_BASELINE", tmp_path / "baseline.json")
    assert (await client.get("/api/evals")).json()["runs"] == []
    (tmp_path / "golden-20261126T100000-aaaaaa.json").write_text(
        json.dumps({"model": "m", "scores": [{"id": "h1", "passed": True}], "aggregates": []})
    )
    (tmp_path / "golden-20261126T110000-bbbbbb.json").write_text("{not json")
    (tmp_path / "baseline.json").write_text(json.dumps({"model": "m", "hunts": {}}))
    data = (await client.get("/api/evals")).json()
    assert [r["name"] for r in data["runs"]] == ["golden-20261126T100000-aaaaaa"]
    assert data["runs"][0]["scores"][0]["id"] == "h1" and data["baseline"]["model"] == "m"
    assert data["classification"]
