"""What a few hundred hosts lose on the way to the model (review item 10).

Synthetic, no lab and no model. One dataset, hosts ``h-000`` .. ``h-399``. The first 20
hosts have 100 events each and come first; the other 380 have 30 each. A normal query keeps
1000 rows, an analytic query 10000. The text the model reads then keeps the 3 most common
values and 15 sample rows.
"""

from __future__ import annotations

import re
from datetime import timedelta

from ogar.analytics.render import render_summary
from ogar.backends.base import QueryLanguage
from ogar.backends.memory import MemorySiemBackend
from ogar.domain.models import QueryContext
from ogar.evidence.store import FilesystemEvidenceStore
from ogar.services.query import QueryService
from tests.conftest import ANALYST, T0

HOSTS = 400
LOUD = 20
LOUD_EACH = 100
QUIET_EACH = 30
TOTAL = LOUD * LOUD_EACH + (HOSTS - LOUD) * QUIET_EACH
QUERY = (
    'FROM logs-* | WHERE event.dataset == "endpoint.events.process" '
    "| KEEP @timestamp, host.name, process.name"
)
_HOST = re.compile(r"h-\d{3}")


def _host(index: int) -> str:
    return f"h-{index:03d}"


def _docs() -> list[dict[str, object]]:
    docs: list[dict[str, object]] = []
    second = 0
    for index in range(HOSTS):
        count = LOUD_EACH if index < LOUD else QUIET_EACH
        for _ in range(count):
            docs.append(
                {
                    "@timestamp": (T0 + timedelta(seconds=second)).isoformat(),
                    "event.dataset": "endpoint.events.process",
                    "host.name": _host(index),
                    "process.name": "cmd.exe",
                }
            )
            second += 1
    return docs


def _named(summary_text: str) -> set[str]:
    return set(_HOST.findall(summary_text))


async def test_row_cap_and_top_values_hide_hosts(sessions, operation, tmp_path) -> None:  # type: ignore[no-untyped-def]
    assert TOTAL == 13_400
    backend = MemorySiemBackend({"logs-endpoint.events.process-default": _docs()})
    guard = QueryService(sessions, backend, FilesystemEvidenceStore(tmp_path / "ev"))
    ctx = QueryContext(operation=operation, actor=ANALYST)

    normal = await guard.run(ctx, language=QueryLanguage.ESQL, text=QUERY)
    analytic = await guard.run(ctx, language=QueryLanguage.ESQL, text=QUERY, analytic=True)
    assert normal.ok and normal.summary is not None
    assert analytic.ok and analytic.summary is not None

    # 1000 rows is exactly the first 10 loud hosts. The other 390 never reach the summary,
    # so its distinct-count is 10, not 400, and the true total 13400 is not in the text.
    normal_hosts = next(c for c in normal.summary.columns if c.name == "host.name")
    normal_text = render_summary(normal.summary)
    assert normal.summary.truncated and normal.summary.row_count == 1000
    assert normal_hosts.cardinality == 10
    assert [name for name, _ in normal_hosts.top] == [_host(i) for i in range(5)]
    assert _named(normal_text) == {_host(0), _host(1), _host(2)}
    assert "10 distinct" in normal_text and "TRUNCATED" in normal_text
    assert "13400" not in normal_text and _host(10) not in normal_text

    # 10000 rows: 20 loud hosts, then 266 quiet hosts in full and 20 events of the next.
    # 113 hosts stay out. Of the 287 hosts that are in, the model is shown three names.
    kept = 10_000
    after_loud = kept - LOUD * LOUD_EACH
    full_quiet, remainder = divmod(after_loud, QUIET_EACH)
    partial = LOUD + full_quiet
    analytic_hosts = next(c for c in analytic.summary.columns if c.name == "host.name")
    analytic_text = render_summary(analytic.summary)
    assert analytic.summary.truncated and analytic.summary.row_count == kept
    assert analytic_hosts.cardinality == partial + 1
    assert remainder == 20 and analytic_hosts.cardinality == 287
    assert _named(analytic_text) == {_host(0), _host(1), _host(2)}
    assert "287 distinct" in analytic_text
    assert _host(partial) not in analytic_text and _host(HOSTS - 1) not in analytic_text
