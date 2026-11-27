"""Operational metrics in the Prometheus text format, for a scraper inside the same network.

Pull only: OGAR sends nothing anywhere (air-gap rule); whoever may read the API may scrape
``/metrics``. Every number is an aggregate straight from the database, so it is correct after a
restart and the same on every replica. No labels carry operation names, hosts or other content.
"""

from __future__ import annotations

from collections.abc import Iterable
from importlib.metadata import PackageNotFoundError, version

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ogar.db.models import (
    ActionRequestRow,
    AgentStepRow,
    AssetFactRow,
    MissionRow,
    OperationRow,
    QueryLedgerRow,
)

try:
    __version__ = version("ogar")
except PackageNotFoundError:  # running from a source tree that was never installed
    __version__ = "unknown"

CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"

Sample = tuple[dict[str, str], float]


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _family(name: str, kind: str, text: str, samples: Iterable[Sample]) -> list[str]:
    lines = [f"# HELP {name} {text}", f"# TYPE {name} {kind}"]
    for labels, value in samples:
        rendered = ",".join(f'{k}="{_escape(v)}"' for k, v in sorted(labels.items()))
        number = int(value) if float(value).is_integer() else value
        lines.append(f"{name}{{{rendered}}} {number}" if rendered else f"{name} {number}")
    return lines


async def render(session: AsyncSession, jobs_by_status: dict[str, int]) -> str:
    """The whole exposition. A handful of grouped counts; no per-row work."""
    out: list[str] = []
    out += _family("ogar_build_info", "gauge", "OGAR version.", [({"version": __version__}, 1)])

    n_ops = await session.scalar(select(func.count()).select_from(OperationRow))
    out += _family("ogar_operations", "gauge", "Operations defined.", [({}, n_ops or 0)])

    missions = (
        await session.execute(select(MissionRow.status, func.count()).group_by(MissionRow.status))
    ).all()
    out += _family(
        "ogar_missions", "gauge", "Missions by status.", [({"status": s}, n) for s, n in missions]
    )

    queries = (
        await session.execute(
            select(
                QueryLedgerRow.backend, QueryLedgerRow.language, QueryLedgerRow.status, func.count()
            ).group_by(QueryLedgerRow.backend, QueryLedgerRow.language, QueryLedgerRow.status)
        )
    ).all()
    out += _family(
        "ogar_queries_total",
        "counter",
        "Ledger queries: every query that reached the guard, by outcome.",
        [({"backend": b, "language": lang, "status": s}, n) for b, lang, s, n in queries],
    )

    actions = (
        await session.execute(
            select(ActionRequestRow.status, func.count()).group_by(ActionRequestRow.status)
        )
    ).all()
    out += _family(
        "ogar_action_requests",
        "gauge",
        "Write actions by state (pending = waiting for a human decision).",
        [({"status": s}, n) for s, n in actions],
    )

    llm = (
        await session.execute(
            select(
                AgentStepRow.role,
                func.count(),
                func.coalesce(func.sum(AgentStepRow.prompt_tokens), 0),
                func.coalesce(func.sum(AgentStepRow.cached_tokens), 0),
                func.coalesce(func.sum(AgentStepRow.completion_tokens), 0),
                func.coalesce(func.sum(AgentStepRow.duration_ms), 0),
            )
            .where(AgentStepRow.kind == "llm")
            .group_by(AgentStepRow.role)
        )
    ).all()
    out += _family(
        "ogar_llm_calls_total", "counter", "LLM turns by agent role.",
        [({"role": r}, n) for r, n, *_ in llm],
    )  # fmt: skip
    tokens: list[Sample] = []
    for role, _n, prompt, cached, completion, _ms in llm:
        tokens += [
            ({"role": role, "kind": "prompt"}, prompt),
            ({"role": role, "kind": "prompt_cached"}, cached),
            ({"role": role, "kind": "completion"}, completion),
        ]
    out += _family("ogar_llm_tokens_total", "counter", "LLM tokens by role and kind.", tokens)
    out += _family(
        "ogar_llm_seconds_total", "counter", "Time spent waiting for the model, by role.",
        [({"role": r}, ms / 1000) for r, _n, _p, _c, _o, ms in llm],
    )  # fmt: skip

    facts = (
        await session.execute(
            select(AssetFactRow.status, func.count()).group_by(AssetFactRow.status)
        )
    ).all()
    out += _family(
        "ogar_facts",
        "gauge",
        "Environment facts by state (proposed = waiting for an analyst).",
        [({"status": s}, n) for s, n in facts],
    )
    out += _family(
        "ogar_jobs",
        "gauge",
        "Analyst-started jobs this process remembers, by state.",
        [({"status": s}, n) for s, n in sorted(jobs_by_status.items())],
    )
    return "\n".join(out) + "\n"
