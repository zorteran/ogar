"""Sources defined in the UI and operations created from it (ADR-020)."""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import ValidationError
from sqlalchemy import select

from ogar.agents.deps import Deps
from ogar.api.app import app
from ogar.config import Settings
from ogar.db.models import AuditLogRow, SourceRow
from ogar.db.session import SessionFactory
from ogar.domain.models import Operation
from ogar.services import operations, secretbox, sources
from tests.conftest import ANALYST, T0

KEY = "c2VjcmV0LWtleS12YWx1ZQ=="
PEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"


def _settings(tmp_path: Path) -> Settings:
    s = Settings()
    s.secrets.key_path = tmp_path / "secret.key"
    s.secrets.run_dir = tmp_path / "run"
    return s


def _body(**kw: Any) -> sources.SourceInput:
    base: dict[str, Any] = {"url": "https://es.lab.test:9200", "api_key": KEY}
    return sources.SourceInput(**(base | kw))


def test_secretbox_round_trip_and_key_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OGAR_SECRET_KEY", raising=False)
    s = _settings(tmp_path)
    token = secretbox.seal(s, {"api_key": KEY})
    assert KEY not in token and secretbox.unseal(s, token) == {"api_key": KEY}
    assert (s.secrets.key_path.stat().st_mode & 0o777) == 0o600
    s.secrets.key_path.unlink()  # the key is gone: the secret must not be readable
    with pytest.raises(secretbox.SecretError):
        secretbox.unseal(s, token)
    other = _settings(tmp_path / "other")
    secretbox.seal(other, {"x": 1})
    with pytest.raises(secretbox.SecretError, match="cannot be decrypted"):
        secretbox.unseal(other, token)


def test_input_rules() -> None:
    for bad in (
        {"url": "ftp://x"},
        {"url": "https://user:pw@es.lab.test"},
        {"ca_pem": "not a certificate"},
        {"environment": "Prod Env"},
        {"extra_field": 1},
    ):
        with pytest.raises(ValidationError):
            _body(**bad)
    assert _body(url="https://es.lab.test:9200/").url == "https://es.lab.test:9200"


async def test_create_update_rotate_and_overlay(
    sessions: SessionFactory, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("OGAR_SECRET_KEY", raising=False)
    s = _settings(tmp_path)
    async with sessions() as session, session.begin():
        view = await sources.create_source(
            session, s, name="goad", body=_body(environment="lab", ca_pem=PEM), actor=ANALYST
        )
    assert view.has_api_key and view.has_ca and view.version == 1
    assert KEY not in view.model_dump_json()  # a view never carries the secret
    async with sessions() as session:
        row = (await session.execute(select(SourceRow))).scalar_one()
        assert KEY not in (row.secret_enc or "") and row.url == "https://es.lab.test:9200"
        assert sources.apply_overlay(s, [row]) == []
    cfg = s.source("goad")
    assert cfg.siem.elastic.api_key is not None
    assert cfg.siem.elastic.api_key.get_secret_value() == KEY
    assert (
        cfg.siem.elastic.ca_path is not None and cfg.siem.elastic.ca_path.read_text() == PEM + "\n"
    )
    # the file's implicit environment stays, the new one appears next to it
    assert set(s.environment_names()) == {"default", "lab"}
    assert s.environment_def("lab").primary == "goad"

    # address change without a key: the stored key is kept; then a rotation
    async with sessions() as session, session.begin():
        moved = await sources.update_source(
            session, s, name="goad",
            body=_body(environment="lab", url="https://es2.lab.test:9200", api_key=None),
            actor=ANALYST,
        )  # fmt: skip
        assert moved.version == 2 and moved.has_api_key and moved.has_ca
    async with sessions() as session, session.begin():
        await sources.update_source(
            session, s, name="goad",
            body=_body(environment="lab", url="https://es2.lab.test:9200", api_key="bmV3LWtleQ=="),
            actor=ANALYST,
        )  # fmt: skip
    async with sessions() as session:
        row = (await session.execute(select(SourceRow))).scalar_one()
        sources.apply_overlay(s, [row])
        audits = (
            (await session.execute(select(AuditLogRow).where(AuditLogRow.action.like("source.%"))))
            .scalars()
            .all()
        )
    key = s.source("goad").siem.elastic.api_key
    assert key is not None and key.get_secret_value() == "bmV3LWtleQ=="
    assert s.source("goad").siem.elastic.url == "https://es2.lab.test:9200"
    text = " ".join(str(a.detail) for a in audits)
    assert "rotated" in text and KEY not in text and "bmV3LWtleQ==" not in text
    assert [a.action for a in audits] == ["source.create", "source.update", "source.update"]

    # disabling removes it from the configuration again
    row.enabled = False
    sources.apply_overlay(s, [row])
    assert "goad" not in s.source_names() and s.environment_names() == ["default"]


async def test_a_stored_source_cannot_take_a_file_name(
    sessions: SessionFactory, tmp_path: Path
) -> None:
    s = _settings(tmp_path)
    sources.apply_overlay(s, [])
    async with sessions() as session:
        with pytest.raises(sources.SourceInputError, match="configuration file"):
            await sources.create_source(session, s, name="default", body=_body(), actor=ANALYST)
        with pytest.raises(sources.SourceInputError):
            await sources.create_source(session, s, name="Bad Name", body=_body(), actor=ANALYST)


def test_pattern_suggestions() -> None:
    names = [
        ".ds-logs-system.security-default-2026.11.27-000001",
        ".ds-logs-endpoint.events.process-default-2026.11.27-000001",
        "filebeat-9.3.0-2026.11.26",
        "sonda01:filebeat-9.3.0",
        ".kibana_9.5.2_001",
        ".fleet-agents-7",
    ]
    assert sources.suggest_patterns(names) == ["logs-*", "filebeat-*", "sonda01:filebeat-*"]


async def test_rolling_window_and_audited_scope_change(
    sessions: SessionFactory, operation: Operation
) -> None:
    wider = operation.scope.model_copy(
        update={"index_patterns": [*operation.scope.index_patterns, "extra-*"], "window_days": 7}
    )
    async with sessions() as session:
        with pytest.raises(ValueError, match="reason"):
            await operations.update_scope(
                session, operation.id, scope=wider, reason=" ", actor=ANALYST
            )
    async with sessions() as session, session.begin():
        changed = await operations.update_scope(
            session, operation.id, scope=wider, reason="new sensor was connected", actor=ANALYST
        )
    assert "extra-*" in changed.scope.index_patterns
    span = changed.scope.time_to - changed.scope.time_from
    assert span.days == 7 and changed.scope.time_to > T0  # anchored at now, not at creation
    async with sessions() as session:
        row = (
            await session.execute(
                select(AuditLogRow).where(AuditLogRow.action == "operation.scope_change")
            )
        ).scalar_one()
    assert row.detail["added"] == ["extra-*"] and row.detail["removed"] == []
    assert row.detail["reason"] == "new sensor was connected" and "before" in row.detail


# ------------------------------------------------------------------ API


@pytest.fixture
async def client(deps: Deps, tmp_path: Path) -> AsyncIterator[httpx.AsyncClient]:
    deps.settings.api.auth = "none"
    deps.settings.secrets.key_path = tmp_path / "secret.key"
    deps.settings.secrets.run_dir = tmp_path / "run"
    app.state.deps = deps
    app.state.tasks = set()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://ogar.test"
    ) as http:
        yield http


async def test_api_create_operation_and_change_scope(
    client: httpx.AsyncClient, deps: Deps, operation: Operation
) -> None:
    env = deps.settings.environment_def(operation.environment)
    body = {
        "name": "from-ui",
        "environment": operation.environment,
        "sources": {env.primary: ["logs-*"]},
        "window": {"days": 7},
        "allowed_actions": [],
    }
    made = await client.post("/api/operations", json=body)
    assert made.status_code == 201, made.text
    op = made.json()
    assert op["scope"]["index_patterns"] == ["logs-*"] and op["scope"]["window_days"] == 7
    assert (await client.post("/api/operations", json=body)).status_code == 409  # same name
    for bad in (
        {**body, "name": "x1", "sources": {"nope": ["logs-*"]}},  # source outside the environment
        {**body, "name": "x2", "window": {"days": 7, "time_from": "2026-01-01T00:00:00Z"}},
        {**body, "name": "x3", "allowed_actions": ["rm.rf"]},
        {**body, "name": "x4", "sources": {env.primary: []}},
    ):
        assert (await client.post("/api/operations", json=bad)).status_code == 422, bad
    change = {
        "sources": {env.primary: ["logs-*", "filebeat-*"]},
        "window": {"days": 14},
        "reason": "x",
    }
    assert (await client.put(f"/api/operations/{op['id']}/scope", json=change)).status_code == 422
    change["reason"] = "a second data set was onboarded"
    done = await client.put(f"/api/operations/{op['id']}/scope", json=change)
    assert done.status_code == 200 and done.json()["scope"]["window_days"] == 14
    history = (await client.get(f"/api/operations/{op['id']}/scope-history")).json()
    assert [h["action"] for h in history] == ["operation.scope_change", "operation.create"]
    assert history[0]["detail"]["added"] == ["filebeat-*"] and "before" not in history[0]["detail"]


async def test_api_sources_list_never_returns_a_secret(client: httpx.AsyncClient) -> None:
    made = await client.post(
        "/api/sources/goad",
        json={"url": "https://es.lab.test:9200", "api_key": KEY, "environment": "lab"},
    )
    assert made.status_code == 201, made.text
    listing = await client.get("/api/sources")
    assert KEY not in listing.text
    names = {s["name"]: s for s in listing.json()["sources"]}
    assert names["goad"]["origin"] == "stored" and names["goad"]["has_api_key"] is True
    assert any(s["origin"] == "file" for s in names.values())
    assert (
        await client.post("/api/sources/goad", json={"url": "https://x.test"})
    ).status_code == 409
    moved = await client.put(
        "/api/sources/goad", json={"url": "https://es9.lab.test:9200", "environment": "lab"}
    )
    assert moved.status_code == 200 and moved.json()["source"]["version"] == 2
    assert moved.json()["source"]["has_api_key"] is True  # kept
    envs = {e["name"] for e in (await client.get("/api/environments")).json()}
    assert "lab" in envs  # connections were reloaded without a restart
    assert (
        await client.put("/api/sources/ghost", json={"url": "https://x.test"})
    ).status_code == 404
