"""Compact, bounded text renderings of results for LLM contexts."""

from __future__ import annotations

from typing import Any

from ogar.backends.warnings import WarningCode
from ogar.backends.warnings import classify as classify_warning
from ogar.evidence.redact import redact_secrets
from ogar.evidence.summary import ResultSummary
from ogar.services.query import QueryOutcome

MAX_SAMPLE_ROWS = 15
MAX_CELL = 120
#: log text a model must not treat as instructions (ADR is unnecessary: one render path)
_UNTRUSTED_SUFFIXES = (
    "command_line",
    "commandline",
    ".args",
    "dns.question.name",
    "dns.answers.name",
    "dns.question.registered_domain",
)


def is_untrusted_field(name: str) -> bool:
    """Command lines and DNS names: data from the logs, not text the model should obey."""
    return name.lower().endswith(_UNTRUSTED_SUFFIXES)


def mark_untrusted(name: str, text: str) -> str:
    """Wrap an untrusted field's already-rendered text. A ``[[`` inside the value cannot
    close the marker."""
    if not text or not is_untrusted_field(name):
        return text
    return f"[[data]]{text.replace('[[', '[[ ')}[[/data]]"


def short_id(value: Any) -> str:
    return str(value).replace("-", "")[:8]


def _cell(value: Any) -> str:
    """One value as the model sees it. Every cell of every result passes through here, so
    this is the single point where secrets in command lines are masked (the evidence store
    keeps the raw result)."""
    text = redact_secrets(str(value))
    return text if len(text) <= MAX_CELL else text[:MAX_CELL] + "…"


def render_cell(value: Any) -> str:
    return _cell(value)


def render_summary(summary: ResultSummary, *, rows: int = MAX_SAMPLE_ROWS) -> str:
    lines = [f"rows: {summary.row_count}{' (TRUNCATED at row cap)' if summary.truncated else ''}"]
    if summary.row_count == 0:
        return lines[0]
    if summary.row_count > rows:
        lines.append("column profile (name: distinct values, top value x count):")
        for col in summary.columns[:20]:
            top = ", ".join(f"{mark_untrusted(col.name, _cell(v))} x{n}" for v, n in col.top[:3])
            lines.append(f"  {col.name}: {col.cardinality} distinct; {top}")
    if summary.time_histogram:
        first, last = summary.time_histogram[0].start, summary.time_histogram[-1].start
        lines.append(f"time span: {first.isoformat()} .. {last.isoformat()}")
    lines.append(f"first {min(rows, len(summary.samples))} rows:")
    for sample in summary.samples[:rows]:
        lines.append(
            "  "
            + " | ".join(
                f"{k}={mark_untrusted(k, _cell(v))}" for k, v in sample.items() if v is not None
            )
        )
    if summary.row_count > rows:
        lines.append(f"  … {summary.row_count - rows} more rows not shown (stored as evidence)")
    return "\n".join(lines)


def with_hint(hint: str | None) -> str:
    """Suffix for a rejection text: a newline plus the repair hint, or nothing."""
    return f"\nHINT: {hint}" if hint else ""


MAX_SIEM_WARNINGS = 3
ROWS_DROPPED_LINE = (
    "WARNING: the SIEM skipped rows while evaluating this query (multi-valued field in a "
    "comparison). This result is INCOMPLETE and proves nothing about absence. Use find_events, "
    'or MV_CONTAINS(<field>, "<value>") / MATCH(<field>, "<value>").'
)


def _warning_lines(outcome: QueryOutcome) -> str:
    """Lines (each with a leading newline) for what the SIEM said about the answer."""
    lines = []
    if outcome.rows_may_be_missing:
        lines.append(ROWS_DROPPED_LINE)
    other = [
        w
        for w in outcome.warnings
        if (c := classify_warning(w)) is None or c.code is not WarningCode.ROWS_DROPPED
    ]
    lines += [f"SIEM warning: {redact_secrets(w)}" for w in other[:MAX_SIEM_WARNINGS]]
    return "".join(f"\n{line}" for line in lines)


def render_outcome(outcome: QueryOutcome, source_label: str = "") -> str:
    """What a worker sees after a query: status, ledger id and a bounded summary.

    ``source_label`` is the head-line suffix naming a non-primary source (``" | source: x"``).
    """
    head = (
        f"ledger_id: {short_id(outcome.ledger_id)}{source_label} | status: {outcome.status.value}"
    )
    if not outcome.ok or outcome.summary is None:
        return f"{head}\nREJECTED: {outcome.reason}{with_hint(outcome.hint)}"
    head += _warning_lines(outcome)
    if outcome.incomplete:
        head += (
            f"\nINCOMPLETE: no (full) answer from cluster(s): {', '.join(outcome.incomplete)} - "
            "absence of hits proves nothing for them."
        )
    return f"{head}\n{render_summary(outcome.summary)}"
