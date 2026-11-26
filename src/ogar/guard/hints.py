"""Deterministic repair hints for rejected queries (presentation only, no LLM).

``repair_hint`` maps a rejection reason (as produced by the guard or by the SIEM dry-run) to ONE
short, imperative line that the agent sees next to the raw reason. Table-driven; first match wins.
The hint never influences guard decisions, statuses, the ledger or the audit trail.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

MAX_HINT_CHARS = 220

_STATS_EXAMPLE = "STATS n = COUNT(*) BY b = BUCKET(@timestamp, 1 hour)"

# commonly invented function name (upper-case) -> the valid ES|QL idiom
_FUNCTION_IDIOMS: dict[str, str] = {
    "COUNT_IF": "use COUNT(CASE(cond, 1, null)) inside STATS",
    "COUNTIF": "use COUNT(CASE(cond, 1, null)) inside STATS",
    "COUNT_DISTINCT_IF": "use COUNT_DISTINCT(CASE(cond, field, null)) inside STATS",
    "LEN": "use LENGTH(s)",
    "STRLEN": "use LENGTH(s)",
    "CONTAINS": 'use s LIKE "*x*"',
    "REGEXP": 'use s RLIKE "pattern"',
    "REGEX": 'use s RLIKE "pattern"',
    "IF": "use CASE(cond, a, b)",
    "ISNULL": "use x IS NULL",
    "DATE_HISTOGRAM": f"use {_STATS_EXAMPLE}",
    "DATE_BUCKET": f"use {_STATS_EXAMPLE}",
    "UNIQ": "use COUNT_DISTINCT(x) inside STATS",
    "DISTINCT_COUNT": "use COUNT_DISTINCT(x) inside STATS",
    "DC": "use COUNT_DISTINCT(x) inside STATS",
    "SUBSTR": "use SUBSTRING(s, start, len)",
    "LOWER": "use TO_LOWER(s)",
    "UPPER": "use TO_UPPER(s)",
}


def _short(name: str, limit: int = 60) -> str:
    return name if len(name) <= limit else name[: limit - 1] + "…"


@dataclass(frozen=True)
class _Rule:
    pattern: re.Pattern[str]
    build: Callable[[re.Match[str]], str | None]
    esql_only: bool = True


def _scope_hint(m: re.Match[str]) -> str | None:
    target, allowed = m.group(1).strip(), m.group(2).strip()
    # a dataset name looks like "zeek.dns": has a dot, no wildcard, no dash-date suffix
    if "." not in target or "*" in target or "," in target or re.search(r"-\d{4}", target):
        return None
    patterns = ",".join(p.strip() for p in allowed.split(",") if p.strip())[:80]
    return (
        f"`{_short(target)}` is a dataset, not an index: "
        f'FROM {patterns} | WHERE event.dataset == "{_short(target)}"'
    )


def _function_hint(m: re.Match[str]) -> str:
    name = m.group(1).strip()
    idiom = _FUNCTION_IDIOMS.get(name.upper())
    if idiom is not None:
        return f"{_short(name)} is not an ES|QL function: {idiom}."
    suggestion = re.search(r"did you mean (?:any of )?\[([^\]]*)\]", m.string)
    extra = f" ES suggests: {_short(suggestion.group(1), 50)}." if suggestion else ""
    return f"{_short(name)} is not an ES|QL function; use only documented ES|QL functions.{extra}"


def _unsupported_type_hint(m: re.Match[str]) -> str:
    return (
        f"`{_short(m.group(1))}` has a type ES|QL cannot read; "
        "use another field or a sub-field (find_fields)."
    )


def _ambiguous_hint(m: re.Match[str]) -> str:
    field = _short(m.group(1))
    return (
        f"`{field}` has different types across the indices in FROM; query only the index "
        f"pattern holding this dataset, or cast: TO_STRING({field})."
    )


ESQL_CCS_LICENCE_RE = re.compile(
    r"valid enterprise licen[cs]e is required to run es\|ql cross-cluster", re.I
)
ESQL_CCS_LICENCE_REASON = (
    "ES|QL cross-cluster search needs an Enterprise-level licence on the querying cluster"
)

_PARSE_HINT = (
    "check ES|QL syntax: commands separated by |, string literals in double quotes, no trailing |."
)

_QUOTE_HINT = (
    "string literals use double quotes; escape inner quotes and backslashes (\\\\), "
    'or use triple quotes """...""".'
)

_RULES: tuple[_Rule, ...] = (
    _Rule(
        ESQL_CCS_LICENCE_RE,
        lambda m: (
            "This is a licence limit of the cluster (ES|QL cross-cluster search needs Enterprise), "
            "not a query error: retrying will not help; drop the remote cluster from FROM "
            "or record a gap."
        ),
    ),
    _Rule(
        re.compile(r"index target '([^']+)' is outside the operation scope \(allowed: ([^)]*)\)"),
        _scope_hint,
        esql_only=False,
    ),
    _Rule(
        re.compile(r"aggregate function \[[^\]]*\] not allowed outside STATS", re.I),
        lambda m: "aggregates only inside STATS: ... | STATS n = COUNT(*) BY field | WHERE n > 5",
    ),
    _Rule(re.compile(r"Unknown function \[([^\]]+)\]"), _function_hint),
    _Rule(
        re.compile(r"Cannot use field \[([^\]]+)\] with unsupported type"), _unsupported_type_hint
    ),
    _Rule(re.compile(r"Cannot use field \[([^\]]+)\] due to ambiguities"), _ambiguous_hint),
    _Rule(
        re.compile(r"Unknown column \[|fields not present in scope"),
        lambda m: "use find_fields to look up real field names for the dataset before querying.",
    ),
    _Rule(
        re.compile(r"cannot use an aggregate \[.*?\] for grouping", re.I),
        lambda m: (
            f"group by fields, not aggregates; name the bucket inside STATS: {_STATS_EXAMPLE}."
        ),
    ),
    _Rule(
        re.compile(r"cannot use grouping function \[.*?\] outside of a STATS", re.I),
        lambda m: f"name the bucket inside STATS: {_STATS_EXAMPLE}.",
    ),
    _Rule(
        re.compile(r"argument of \[.*?\] must be \[|has arguments with incompatible types"),
        lambda m: "cast explicitly: TO_STRING / TO_LONG / TO_DOUBLE / TO_IP / TO_DATETIME.",
    ),
    _Rule(
        re.compile(r"Invalid pattern for LIKE"),
        lambda m: (
            "LIKE uses * and ? wildcards and the pattern must be a string literal; "
            "use RLIKE for regex."
        ),
    ),
    _Rule(
        re.compile(r"token recognition error at: '[^\n]*\""),
        lambda m: _QUOTE_HINT,
    ),
    _Rule(
        re.compile(
            r"mismatched input|extraneous input|token recognition error|no viable alternative"
        ),
        lambda m: _PARSE_HINT,
    ),
)


def repair_hint(language: str, status: str, reason: str) -> str | None:
    """One actionable hint for a rejection, or ``None``. ``status`` is the query status value."""
    if not reason or not (status.startswith("rejected") or status == "error"):
        return None
    esql = language.lower() == "esql"
    for rule in _RULES:
        if rule.esql_only and not esql:
            continue
        match = rule.pattern.search(reason)
        if match is None:
            continue
        hint = rule.build(match)
        if hint is None:
            return None
        hint = " ".join(hint.split())
        return hint if len(hint) <= MAX_HINT_CHARS else hint[: MAX_HINT_CHARS - 1] + "…"
    return None
