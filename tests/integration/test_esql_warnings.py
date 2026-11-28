"""A comparison on a multi-valued field makes Elasticsearch drop the row and say so only in a
``Warning`` response header. Against a real cluster: the header is parsed into a ``rows_dropped``
warning, and the safe forms return the row without one.

The query goes straight to the backend, past the guard (which refuses the unsafe form up front).
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from ogar.backends.base import QueryLanguage, QueryRequest
from ogar.backends.warnings import rows_may_be_missing
from ogar.domain.models import TimeRange
from tests.integration import es_fixture

pytestmark = pytest.mark.integration

START = datetime(2026, 1, 1, tzinfo=UTC)
WINDOW = TimeRange(start=START - timedelta(hours=1), end=START + timedelta(days=1))


def _docs() -> list[dict[str, object]]:
    def doc(i: int, action: object) -> dict[str, object]:
        return {
            "@timestamp": (START + timedelta(seconds=i)).isoformat(),
            "event": {"dataset": "endpoint.events.process", "action": action},
            "process": {"name": f"p{i}.exe"},
        }

    return [doc(0, ["end", "start"]), doc(1, "start"), doc(2, "start"), doc(3, "end")]


def _request(where: str) -> QueryRequest:
    return QueryRequest(
        language=QueryLanguage.ESQL,
        text=f"FROM logs-warn-1 | WHERE {where} | KEEP process.name | SORT process.name",
        time_range=WINDOW,
    )


async def test_multi_value_comparison_returns_a_rows_dropped_warning() -> None:
    async with es_fixture.seeded_elastic_backend({"logs-warn-1": _docs()}) as backend:
        unsafe = await backend.execute(_request('event.action == "start"'))
        assert unsafe.rows == [["p1.exe"], ["p2.exe"]]  # the multi-valued document vanished
        assert rows_may_be_missing(unsafe.warnings), unsafe.warnings
        assert any("treating result as null" in w for w in unsafe.warnings)

        safe = await backend.execute(_request('MATCH(event.action, "start")'))
        assert safe.rows == [["p0.exe"], ["p1.exe"], ["p2.exe"]]
        assert not rows_may_be_missing(safe.warnings), safe.warnings
