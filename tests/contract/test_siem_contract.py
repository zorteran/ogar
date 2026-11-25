"""Contract every SiemBackend must honour. Runs against the in-memory backend always and
against a real Elasticsearch with ``-m integration``. A second SIEM passes stage 7 when it
passes this file.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import timedelta

import pytest

from ogar.backends.base import (
    BackendError,
    QueryLanguage,
    QueryRequest,
    SiemBackend,
)
from ogar.backends.memory import MemorySiemBackend
from ogar.domain.models import TimeRange
from tests.conftest import T0, sample_indices

WINDOW = TimeRange(start=T0 - timedelta(hours=1), end=T0 + timedelta(hours=1))
SCOPE = ["logs-*"]


@pytest.fixture(params=["memory", pytest.param("elastic", marks=pytest.mark.integration)])
async def siem(request: pytest.FixtureRequest) -> AsyncIterator[SiemBackend]:
    if request.param == "memory":
        yield MemorySiemBackend(sample_indices())
        return
    from tests.integration.es_fixture import seeded_elastic_backend

    async with seeded_elastic_backend(sample_indices()) as backend:
        yield backend


def _req(text: str, **over: object) -> QueryRequest:
    base: dict[str, object] = {"language": QueryLanguage.ESQL, "text": text, "time_range": WINDOW}
    return QueryRequest(**(base | over))  # type: ignore[arg-type]


async def test_capabilities_declare_esql(siem: SiemBackend) -> None:
    caps = await siem.capabilities()
    assert caps.backend == siem.name
    assert QueryLanguage.ESQL in caps.languages


async def test_field_caps_only_cover_requested_patterns(siem: SiemBackend) -> None:
    fields = await siem.field_caps(["logs-zeek*"])
    assert "destination.port" in fields and "network.community_id" in fields
    assert "process.name" not in fields and "employee.salary" not in fields
    assert not any(name.startswith("_") for name in fields)
    assert fields["@timestamp"].types == ("date",)


async def test_execute_returns_columns_and_rows(siem: SiemBackend) -> None:
    result = await siem.execute(
        _req('FROM logs-zeek* | WHERE destination.ip == "203.0.113.7" | KEEP source.ip')
    )
    assert [c.name for c in result.columns] == ["source.ip"]
    assert result.rows == [["10.0.0.5"]] * 5
    assert result.truncated is False


async def test_execute_honours_time_range(siem: SiemBackend) -> None:
    narrow = TimeRange(start=T0, end=T0 + timedelta(minutes=3))
    result = await siem.execute(_req("FROM logs-zeek* | STATS n = COUNT(*)", time_range=narrow))
    assert result.rows == [[3]]


async def test_execute_caps_rows_and_flags_truncation(siem: SiemBackend) -> None:
    result = await siem.execute(_req("FROM logs-zeek* | KEEP source.ip", max_rows=4))
    assert len(result.rows) == 4 and result.truncated is True


async def test_validate_is_a_dry_run(siem: SiemBackend) -> None:
    assert (await siem.validate(_req("FROM logs-zeek* | WHERE destination.port == 443"))).ok
    bad = await siem.validate(_req("FROM logs-zeek* | WHERE no.such.field == 1"))
    assert bad.ok is False and bad.error and "no.such.field" in bad.error


async def test_execute_of_invalid_query_raises_backend_error(siem: SiemBackend) -> None:
    with pytest.raises(BackendError):
        await siem.execute(_req("FROM logs-zeek* | WHERE no.such.field == 1"))


async def test_discover_reports_datasets_sensors_and_community_id(siem: SiemBackend) -> None:
    report = await siem.discover(SCOPE, WINDOW)
    names = {s.name for s in report.streams}
    assert "logs-zeek.connection-default" in names and "secret-hr" not in names
    by_name = {d.dataset: d for d in report.datasets}
    assert set(by_name) == {"zeek.connection", "suricata.eve", "endpoint.events.process"}
    zeek = by_name["zeek.connection"]
    assert (zeek.module, zeek.doc_count, zeek.community_id_count) == ("zeek", 10, 10)
    assert zeek.observer_names == ["sonda-dmz"] and "zeek" in zeek.namespaces
    endpoint = by_name["endpoint.events.process"]
    assert endpoint.community_id_count == 0 and endpoint.host_os_types == ["windows"]


async def test_list_rules_returns_a_list(siem: SiemBackend) -> None:
    assert isinstance(await siem.list_rules(), list)
