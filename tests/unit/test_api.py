from __future__ import annotations

import json
from collections.abc import AsyncIterator

import httpx
import pytest

from ogar.agents import roles
from ogar.agents.deps import Deps
from ogar.agents.engine import run_mission
from ogar.api.app import app, event_stream
from ogar.domain.models import Operation
from tests.helpers import C2, scripted_team


@pytest.fixture
async def client(deps: Deps) -> AsyncIterator[httpx.AsyncClient]:
    app.state.deps = deps
    app.state.tasks = set()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://ogar.test"
    ) as http:
        yield http


async def test_ui_shell_is_served_without_external_resources(client: httpx.AsyncClient) -> None:
    page = await client.get("/")
    assert page.status_code == 200 and "<title>OGAR</title>" in page.text
    assert page.headers["cache-control"] == "no-cache"  # modules must match the installed version
    assert "default-src 'self'" in page.headers["content-security-policy"]
    for asset in (
        "/static/js/main.js",
        "/static/css/tokens.css",
        "/static/css/app.css",
        "/static/i18n/pl.json",
        "/static/i18n/en.json",
        "/static/logo-mark.svg",
    ):
        served = await client.get(asset)
        assert served.status_code == 200 and served.headers["cache-control"] == "no-cache"
    assert "https://" not in page.text and "http://" not in page.text


async def test_mission_lifecycle_over_the_api(
    client: httpx.AsyncClient,
    deps: Deps,
    operation: Operation,
) -> None:
    deps.llm = scripted_team()
    deps.settings.engine.planner_debounce_s = 0.0
    ops = (await client.get("/api/operations")).json()
    assert [o["name"] for o in ops] == ["op-test"]
    created = await client.post(
        f"/api/operations/{operation.id}/missions",
        json={"input_text": "Look for C2 beaconing", "start": False},
        headers={"X-Ogar-User": "anna"},
    )
    assert created.status_code == 201
    mission_id = created.json()["id"]
    import uuid

    mid = uuid.UUID(mission_id)
    await roles.run_intake(deps, operation, mid)
    await run_mission(deps, operation, mid)

    state = (await client.get(f"/api/missions/{mission_id}")).json()
    assert state["mission"]["status"] == "closed" and state["mission"]["created_by"] == "human:anna"
    kinds = {n["kind"] for n in state["nodes"]}
    assert {"hypothesis", "intent", "observation", "finding", "gap"} <= kinds
    assert any(a["target_kind"] == "technique" for a in state["anchors"])
    assert state["tokens"]["prompt"] > 0

    ledger = (await client.get(f"/api/missions/{mission_id}/ledger")).json()
    assert len(ledger) == 1 and ledger[0]["status"] == "ok"
    evidence = (await client.get(f"/api/evidence/{ledger[0]['evidence_ref']}?rows=5")).json()
    assert evidence["total"] == 40 and len(evidence["rows"]) == 5
    assert (await client.get("/api/evidence/" + "0" * 64)).status_code == 404
    assert (await client.get("/api/evidence/..%2f..%2fetc")).status_code == 404

    note = await client.post(
        f"/api/missions/{mission_id}/notes", json={"text": "sprawdzić też proxy", "hint": True}
    )
    assert note.status_code == 201
    lead_id = await deps.hunt.record_lead(mid, text="look at 10.0.0.77", actor=roles.PLANNER)
    triaged = await client.post(
        f"/api/missions/{mission_id}/leads/{lead_id.hex[:8]}",
        json={"status": "accepted", "assignee": "anna"},
    )
    assert triaged.status_code == 200
    state = (await client.get(f"/api/missions/{mission_id}")).json()
    lead = next(n for n in state["nodes"] if n["kind"] == "lead")
    assert lead["props"]["status"] == "accepted" and lead["props"]["assignee"] == "anna"
    assert any(n["kind"] == "note" and n["created_by"] == "human:ui" for n in state["nodes"])

    report = await client.get(f"/api/missions/{mission_id}/report", params={"rebuild": "true"})
    assert report.status_code == 200 and C2 in report.text and "sprawdzić też proxy" in report.text
    trace = (await client.get(f"/api/missions/{mission_id}/trace")).json()
    assert {"intake", "planner", "worker"} <= {s["role"] for s in trace}
    env = (await client.get(f"/api/operations/{operation.id}/environment")).json()
    assert env["field_count"] > 5 and not any(n["kind"] == "ecs_field" for n in env["nodes"])
    assert (await client.get(f"/api/operations/{operation.id}/missions")).json()[0][
        "id"
    ] == mission_id

    async def never() -> bool:
        return False

    frames = []
    async for frame in event_stream(deps, mid, 0, never, poll_s=0):
        frames.append(frame)
        if len(frames) == 2:
            break
    first = json.loads(frames[0].split("data: ", 1)[1])
    assert frames[0].startswith("id: ") and "event: mission" in frames[0]
    assert first["kind"] == "mission.created" and first["actor"] == "human:anna"
    resumed = [f async for f in _take(event_stream(deps, mid, first["id"], never, poll_s=0), 1)]
    assert json.loads(resumed[0].split("data: ", 1)[1])["id"] > first["id"]


async def _take(stream: AsyncIterator[str], n: int) -> AsyncIterator[str]:
    async for item in stream:
        yield item
        n -= 1
        if n == 0:
            return


async def test_unknown_ids_are_404(client: httpx.AsyncClient) -> None:
    missing = "00000000-0000-4000-8000-000000000000"
    assert (await client.get(f"/api/missions/{missing}")).status_code == 404
    assert (await client.get(f"/api/operations/{missing}/missions")).status_code == 404
    bad = await client.post(f"/api/operations/{missing}/missions", json={"input_text": "x"})
    assert bad.status_code == 422
