"""Elasticsearch ``Warning`` response headers -> OGAR warnings.

Elasticsearch reports query-time problems that do not fail the request (an ES|QL comparison on a
multi-valued field yields null, so the row silently disappears) only as HTTP ``Warning`` headers:

    299 Elasticsearch-8.15.0-abc "evaluation of [event.action == \\"start\\"] failed,
        treating result as null. Only first 20 failures recorded."

One header line may carry several warnings; text is quote-escaped and may be percent-encoded.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import unquote

from ogar.backends.warnings import WarningCode, clean_warnings, register_pattern

# warn-code SP warn-agent SP "warn-text" [SP "warn-date"]
_WARNING = re.compile(r'\d{3}\s+\S+\s+"((?:\\.|[^"\\])*)"(?:\s+"(?:\\.|[^"\\])*")?')
_ESCAPE = re.compile(r"\\(.)")

# ES|QL: `evaluation of [<expr>] failed, treating result as null. Only first 20 failures recorded.`
# followed by one line naming the cause
register_pattern(
    WarningCode.ROWS_DROPPED, r"evaluation of \[(?P<expr>.*)\] failed, treating result as null"
)
register_pattern(WarningCode.ROWS_DROPPED, r"single-value function encountered multi-value")


def parse_warning_headers(values: list[str]) -> list[str]:
    """Texts of every warning in the given ``Warning`` header values, in order, bounded."""
    out: list[str] = []
    for value in values:
        for m in _WARNING.finditer(value):
            out.append(unquote(_ESCAPE.sub(r"\1", m.group(1))))
    return clean_warnings(out)


def response_warnings(response: Any) -> list[str]:
    """Warnings of an ``httpx.Response`` (all ``Warning`` header lines)."""
    return parse_warning_headers(response.headers.get_list("warning"))
