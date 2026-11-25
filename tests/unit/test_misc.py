from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import select

from ogar.backends.base import Column, QueryResult
from ogar.config import ClassificationConfig, load_settings
from ogar.db.models import AuditLogRow
from ogar.db.session import SessionFactory
from ogar.evidence.store import EvidenceCorruptedError, FilesystemEvidenceStore
from ogar.evidence.summary import MAX_CELL_CHARS, summarize
from ogar.services import operations
from tests.conftest import ANALYST, T0, make_scope


def test_evidence_store_is_content_addressed_and_detects_tampering(tmp_path: Path) -> None:
    store = FilesystemEvidenceStore(tmp_path)
    digest, uri = store.put(b"hello")
    assert store.put(b"hello") == (digest, uri)
    assert store.get(digest) == b"hello"
    path = tmp_path / digest[:2] / digest[2:4] / digest
    path.chmod(0o640)
    path.write_bytes(b"tampered")
    with pytest.raises(EvidenceCorruptedError):
        store.get(digest)
    with pytest.raises(ValueError):
        store.get("../../etc/passwd")


def test_summary_is_bounded_and_deterministic() -> None:
    rows = [
        [(T0 + timedelta(minutes=i)).isoformat(), f"host-{i % 3}", "x" * 1000, [1, 2]]
        for i in range(100)
    ]
    result = QueryResult(
        columns=[
            Column(name="@timestamp", type="date"),
            Column(name="host.name", type="keyword"),
            Column(name="blob", type="keyword"),
            Column(name="multi", type="long"),
        ],
        rows=rows,
        truncated=True,
    )
    summary = summarize(result, sample_size=20)
    assert summary.row_count == 100 and summary.truncated and summary.long_tail_rows == 80
    assert len(summary.samples) == 20
    assert len(summary.samples[0]["blob"]) < MAX_CELL_CHARS + 30
    host = next(c for c in summary.columns if c.name == "host.name")
    assert host.cardinality == 3 and host.top[0] == ("host-0", 34)
    multi = next(c for c in summary.columns if c.name == "multi")
    assert multi.cardinality == 2  # multi-values are counted individually
    assert sum(b.count for b in summary.time_histogram) == 100
    assert len(summary.time_histogram) <= 24
    assert summarize(result, 20) == summary
    assert len(summary.model_dump_json()) < 20_000


def test_summary_of_empty_result() -> None:
    summary = summarize(QueryResult(columns=[Column(name="@timestamp", type="date")], rows=[]))
    assert summary.row_count == 0 and summary.samples == [] and summary.time_histogram == []


async def test_operation_create_validates_classification_and_audits(
    sessions: SessionFactory,
) -> None:
    levels = ClassificationConfig()
    async with sessions() as session, session.begin():
        op = await operations.create_operation(
            session,
            name="op-1",
            scope=make_scope(),
            classification="JAWNE",
            classifications=levels,
            actor=ANALYST,
        )
    async with sessions() as session:
        assert (await operations.get_operation(session, "op-1")).id == op.id
        assert (await operations.get_operation(session, str(op.id))).scope == op.scope
        with pytest.raises(operations.OperationNotFoundError):
            await operations.get_operation(session, "nope")
        with pytest.raises(ValueError, match="unknown classification"):
            await operations.create_operation(
                session,
                name="op-2",
                scope=make_scope(),
                classification="TOP",
                classifications=levels,
                actor=ANALYST,
            )
        audit = (await session.execute(select(AuditLogRow))).scalars().all()
        assert [(a.action, a.actor_type, a.actor_id) for a in audit] == [
            ("operation.create", "human", "tester")
        ]


def test_settings_env_overrides_yaml(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = tmp_path / "config.yaml"
    cfg.write_text(
        "language: en\nsiem:\n  backend: memory\n  elastic:\n    url: https://from-yaml:9200\n"
        "    kibana_space: dev\n"
    )
    monkeypatch.setenv("OGAR_SIEM__ELASTIC__URL", "https://from-env:9200")
    monkeypatch.setenv("OGAR_SIEM__ELASTIC__API_KEY", "s3cr3t-xyz")
    settings = load_settings(cfg)
    assert settings.language == "en" and settings.siem.backend == "memory"
    assert settings.siem.elastic.url == "https://from-env:9200"
    assert settings.siem.elastic.kibana_space == "dev"
    assert settings.siem.elastic.api_key is not None
    assert "s3cr3t-xyz" not in repr(settings)
    with pytest.raises(ValueError):
        cfg.write_text("no_such_option: 1\n")
        load_settings(cfg)
