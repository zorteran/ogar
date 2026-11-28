"""Backend-neutral view of SIEM warnings.

A backend reports warnings as plain text (:attr:`QueryResult.warnings`). Which texts mean "the
engine silently skipped rows" is engine knowledge: each backend registers its own regexes for
the neutral codes below (see ``ogar.backends.elastic.warnings``), and everything above the
backends sees only codes and text. A pattern may carry a named group ``expr`` holding the
expression the engine gave up on.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum

MAX_WARNINGS = 10
MAX_WARNING_CHARS = 300


class WarningCode(StrEnum):
    #: the engine dropped rows while evaluating the query (multi-valued field in a comparison):
    #: the result is incomplete and says nothing about absence
    ROWS_DROPPED = "rows_dropped"


@dataclass(frozen=True)
class Classified:
    code: WarningCode
    #: the expression the engine failed on, when the text names it
    expr: str | None = None


_PATTERNS: list[tuple[WarningCode, re.Pattern[str]]] = []


def register_pattern(code: WarningCode, pattern: str) -> None:
    """Teach the classifier one engine text. Idempotent (modules may be re-imported)."""
    compiled = re.compile(pattern, re.IGNORECASE)
    if (code, compiled) not in _PATTERNS:
        _PATTERNS.append((code, compiled))


def classify(text: str) -> Classified | None:
    for code, pattern in _PATTERNS:
        m = pattern.search(text)
        if m is not None:
            expr = m.groupdict().get("expr")
            return Classified(code, expr.strip() if expr else None)
    return None


def clean_warnings(items: list[str]) -> list[str]:
    """Deduplicated warnings: at most ``MAX_WARNINGS``, each cut to ``MAX_WARNING_CHARS``."""
    out: list[str] = []
    for item in items:
        text = " ".join(str(item).split())
        if len(text) > MAX_WARNING_CHARS:
            text = text[: MAX_WARNING_CHARS - 1] + "…"
        if text and text not in out:
            out.append(text)
        if len(out) >= MAX_WARNINGS:
            break
    return out


def rows_may_be_missing(warnings: list[str] | None) -> bool:
    """True when any warning says the engine skipped rows (so a "no rows" answer proves nothing)."""
    return any(
        (c := classify(w)) is not None and c.code is WarningCode.ROWS_DROPPED
        for w in warnings or []
    )
