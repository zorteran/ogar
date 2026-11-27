"""Contract every SiemBackend must honour.

Runs against the in-memory backend always, and against real Elasticsearch and OpenSearch with
``-m integration``. A new SIEM joins by adding its query dialect to ``DIALECTS`` and a fixture
branch - nothing else in this file changes.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from datetime import timedelta
from typing import Any

import pytest

from ogar.analytics.query_builder import BuildError, EventQuery, Filter, render_dsl
from ogar.backends.base import BackendError, QueryLanguage, QueryRequest, SiemBackend
from ogar.backends.memory import MemorySiemBackend
from ogar.domain.models import TimeRange
from ogar.guard import dsl_inspect
from ogar.guard.policy import PolicyViolation
from tests.conftest import T0, sample_indices

WINDOW = TimeRange(start=T0 - timedelta(hours=1), end=T0 + timedelta(hours=1))
SCOPE = ["logs-*"]

#: the same questions in each backend's native language
DIALECTS: dict[str, dict[str, str]] = {
    "esql": {
        "filter": 'FROM logs-zeek* | WHERE destination.ip == "203.0.113.7" | KEEP source.ip',
        "count": "FROM logs-zeek* | STATS n = COUNT(*)",
        "all": "FROM logs-zeek* | KEEP source.ip",
        "valid": "FROM logs-zeek* | WHERE destination.port == 443",
        "invalid": "FROM logs-zeek* | WHERE no.such.field == 1",
    },
    "ppl": {
        "filter": "source=logs-zeek* | where destination.ip = '203.0.113.7' | fields source.ip",
        "count": "source=logs-zeek* | stats count() as n",
        "all": "source=logs-zeek* | fields source.ip",
        "valid": "source=logs-zeek* | where destination.port = 443",
        "invalid": "source=logs-zeek* | where no.such.field = 1",
    },
}


@pytest.fixture(
    params=[
        "memory",
        pytest.param("elastic", marks=pytest.mark.integration),
        pytest.param("opensearch", marks=pytest.mark.integration),
    ]
)
async def siem(request: pytest.FixtureRequest) -> AsyncIterator[SiemBackend]:
    if request.param == "memory":
        yield MemorySiemBackend(sample_indices())
        return
    from tests.integration import es_fixture

    seeded = (
        es_fixture.seeded_elastic_backend
        if request.param == "elastic"
        else es_fixture.seeded_opensearch_backend
    )
    async with seeded(sample_indices()) as backend:
        yield backend


@pytest.fixture
async def q(siem: SiemBackend) -> Any:
    """Build a request in the backend's own language from a dialect key."""
    language = (await siem.capabilities()).languages[0]
    dialect = DIALECTS[language.value]

    def make(key: str, **over: Any) -> QueryRequest:
        base: dict[str, Any] = {"language": language, "text": dialect[key], "time_range": WINDOW}
        return QueryRequest(**(base | over))

    return make


async def test_capabilities_declare_a_known_language(siem: SiemBackend) -> None:
    caps = await siem.capabilities()
    assert caps.backend == siem.name
    assert caps.languages and caps.languages[0].value in DIALECTS


async def test_field_caps_only_cover_requested_patterns(siem: SiemBackend) -> None:
    fields = await siem.field_caps(["logs-zeek*"])
    assert "destination.port" in fields and "network.community_id" in fields
    assert "process.name" not in fields and "employee.salary" not in fields
    assert not any(name.startswith("_") for name in fields)
    assert fields["@timestamp"].types == ("date",)


async def test_execute_returns_columns_and_rows(siem: SiemBackend, q: Any) -> None:
    result = await siem.execute(q("filter"))
    assert [c.name for c in result.columns] == ["source.ip"]
    assert result.rows == [["10.0.0.5"]] * 5
    assert result.truncated is False


async def test_execute_honours_time_range(siem: SiemBackend, q: Any) -> None:
    narrow = TimeRange(start=T0, end=T0 + timedelta(minutes=3))
    result = await siem.execute(q("count", time_range=narrow))
    assert result.rows == [[3]]


async def test_execute_caps_rows_and_flags_truncation(siem: SiemBackend, q: Any) -> None:
    result = await siem.execute(q("all", max_rows=4))
    assert len(result.rows) == 4 and result.truncated is True


async def test_validate_is_a_dry_run(siem: SiemBackend, q: Any) -> None:
    assert (await siem.validate(q("valid"))).ok
    bad = await siem.validate(q("invalid"))
    assert bad.ok is False and bad.error and "no.such" in bad.error


async def test_execute_of_invalid_query_raises_backend_error(siem: SiemBackend, q: Any) -> None:
    with pytest.raises(BackendError):
        await siem.execute(q("invalid"))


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
    # endpoint-like datasets report which hosts send telemetry (host-coverage visibility)
    assert endpoint.host_names == ["ws-01"] and endpoint.host_count == 1
    assert zeek.host_names == [] and zeek.host_count == 0


async def test_discover_lists_populated_fields_per_dataset(siem: SiemBackend) -> None:
    report = await siem.discover(SCOPE, WINDOW)
    by_name = {d.dataset: d for d in report.datasets}
    mapped = set(await siem.field_caps(SCOPE))
    zeek = by_name["zeek.connection"].fields
    assert zeek == sorted(zeek)
    assert {"destination.port", "network.community_id", "zeek.connection.state"} <= set(zeek)
    # mapped for the scope (other datasets populate it) but never populated in zeek documents
    assert "process.name" in mapped and "process.name" not in zeek
    assert "host.name" in mapped and "host.name" not in zeek
    assert set(zeek) <= mapped
    assert "process.name" in by_name["endpoint.events.process"].fields
    for info in report.datasets:
        assert set(info.fields) <= mapped and "employee.salary" not in info.fields


async def test_list_rules_returns_a_list(siem: SiemBackend) -> None:
    assert isinstance(await siem.list_rules(), list)


async def test_remote_clusters_is_empty_on_a_single_cluster(siem: SiemBackend) -> None:
    """Cross-cluster state (ADR-013): a source without remotes reports none, and never raises."""
    assert await siem.remote_clusters() == []


# ---------------------------------------------------------------------- search envelope (ADR-015)
# Backends that declare QueryLanguage.DSL (Elasticsearch, OpenSearch) run the envelope the program
# builds; the memory backend has no such language and skips these.


@pytest.fixture
async def dsl(siem: SiemBackend) -> Any:
    """Build an envelope request for the zeek sample; skips backends without the language."""
    caps = await siem.capabilities()
    if QueryLanguage.DSL not in caps.languages:
        pytest.skip(f"{caps.backend} has no search envelope")
    fields = await siem.field_caps(SCOPE)

    def make(query: EventQuery, **over: Any) -> QueryRequest:
        base: dict[str, Any] = {
            "language": QueryLanguage.DSL,
            "text": render_dsl(query, fields=fields, max_limit=1000),
            "time_range": WINDOW,
            "target": "logs-zeek*",
        }
        return QueryRequest(**(base | over))

    make.fields = fields  # type: ignore[attr-defined]
    return make


def _zeek(**kw: Any) -> EventQuery:
    return EventQuery(dataset="zeek.connection", **({"limit": 100} | kw))


async def test_envelope_rows(siem: SiemBackend, dsl: Any) -> None:
    query = _zeek(
        filters=[Filter(field="destination.ip", op="eq", values=["203.0.113.7"])],
        show=["source.ip"],
        with_index=True,
    )
    result = await siem.execute(dsl(query))
    names = [c.name for c in result.columns]
    assert "source.ip" in names and names[-1] == "_index"
    assert len(result.rows) == 5 and result.truncated is False
    assert {row[names.index("source.ip")] for row in result.rows} == {"10.0.0.5"}
    assert {row[names.index("_index")] for row in result.rows} == {"logs-zeek.connection-default"}


async def test_envelope_groups_are_counted_and_sorted_by_the_program(
    siem: SiemBackend, dsl: Any
) -> None:
    result = await siem.execute(dsl(_zeek(group_by=["destination.ip"])))
    by = {c.name: i for i, c in enumerate(result.columns)}
    got = {row[by["destination.ip"]]: row[by["count"]] for row in result.rows}
    assert got == {"203.0.113.7": 5, "198.51.100.9": 5}
    rare = await siem.execute(dsl(_zeek(group_by=["destination.ip"], rare=True, limit=1)))
    assert len(rare.rows) == 1


async def test_envelope_groups_by_a_number(siem: SiemBackend, dsl: Any) -> None:
    result = await siem.execute(dsl(_zeek(group_by=["destination.port"])))
    by = {c.name: i for i, c in enumerate(result.columns)}
    assert [(r[by["destination.port"]], r[by["count"]]) for r in result.rows] == [(443, 10)]


async def test_envelope_stats_and_time_window(siem: SiemBackend, dsl: Any) -> None:
    result = await siem.execute(dsl(_zeek(stats_only=True)))
    assert [c.name for c in result.columns] == ["first_seen", "last_seen", "count"]
    assert result.rows[0][2] == 10 and result.rows[0][0] and result.rows[0][1]
    narrow = TimeRange(start=T0, end=T0 + timedelta(minutes=3))
    assert (await siem.execute(dsl(_zeek(stats_only=True), time_range=narrow))).rows[0][2] == 3


async def test_envelope_caps_rows_and_flags_truncation(siem: SiemBackend, dsl: Any) -> None:
    result = await siem.execute(dsl(_zeek(), max_rows=4))
    assert len(result.rows) == 4 and result.truncated is True


async def test_envelope_dry_run(siem: SiemBackend, dsl: Any) -> None:
    assert (await siem.validate(dsl(_zeek()))).ok
    bad = json.dumps({"search": {"query": {"range": {"destination.port": {"gte": "x"}}}}})
    verdict = await siem.validate(dsl(_zeek(), text=bad))
    assert verdict.ok is False and verdict.error


async def test_envelope_unknown_field_is_rejected_before_the_backend(dsl: Any) -> None:
    with pytest.raises(BuildError):
        render_dsl(
            _zeek(filters=[Filter(field="no.such.field", op="eq", values=["x"])]),
            fields=dsl.fields,
        )
    # a hand-written envelope naming it: the referenced field list is exact, so the service
    # compares it with field_caps; a clause off the allowlist never reaches a backend
    text = json.dumps({"search": {"query": {"term": {"no.such.field": {"value": "x"}}}}})
    assert dsl_inspect.inspect(text).referenced_fields == {"no.such.field"}
    with pytest.raises(PolicyViolation):
        dsl_inspect.inspect(json.dumps({"search": {"query": {"script": {"script": "1"}}}}))
