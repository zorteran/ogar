"""Inspection of OpenSearch PPL for the guard: index targets and a command allowlist.

Like the ES|QL inspector this is not a parser. It finds what safety depends on - which indices
a query reads and which commands it uses - and refuses anything it does not recognise.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ogar.guard.esql_inspect import EsqlSyntaxError
from ogar.guard.policy import PolicyViolation

ALLOWED = frozenset(
    {"where", "fields", "stats", "sort", "head", "eval", "dedup", "rename", "top", "rare", "parse"}
)
_SOURCE = re.compile(r"^(?:search\s+)?source\s*=\s*(.+)$", re.IGNORECASE | re.DOTALL)
_TARGET = re.compile(r"^[A-Za-z0-9_.\-*:]+$")


@dataclass
class PplInfo:
    targets: list[str]
    commands: list[str]
    head: str  # the source clause
    tail: str  # everything after the first pipe ("" if none)


def _split(text: str) -> list[str]:
    """Split on pipes outside quotes and backticks."""
    parts, current, quote = [], "", ""
    for ch in text:
        if quote:
            current += ch
            if ch == quote:
                quote = ""
        elif ch in "'\"`":
            quote = ch
            current += ch
        elif ch == "|":
            parts.append(current)
            current = ""
        else:
            current += ch
    if quote:
        raise EsqlSyntaxError("unterminated quote")
    parts.append(current)
    return [p.strip() for p in parts]


def inspect(text: str) -> PplInfo:
    if "[" in text.split("|")[0] or re.search(r"\[\s*(search\s+)?source", text, re.IGNORECASE):
        raise PolicyViolation("subsearches are not allowed")
    parts = _split(text.strip())
    if not parts or not parts[0]:
        raise EsqlSyntaxError("empty query")
    match = _SOURCE.match(parts[0])
    if match is None:
        first = parts[0].split()[0].lower() if parts[0].split() else ""
        if first in ("describe", "show", "explain"):
            raise PolicyViolation(f"{first} does not read operation data")
        raise EsqlSyntaxError("a PPL query must start with source=<index>")
    targets = [t.strip().strip("`") for t in match.group(1).split(",")]
    for target in targets:
        if not _TARGET.match(target):
            raise EsqlSyntaxError(f"unsupported index expression {target!r}")
    commands = []
    for part in parts[1:]:
        name = part.split(None, 1)[0].lower() if part else ""
        if name not in ALLOWED:
            raise PolicyViolation(f"command {name or '(empty)'} is not on the PPL allowlist")
        commands.append(name)
    head, _, tail = text.strip().partition("|")
    return PplInfo(targets=targets, commands=commands, head=head.strip(), tail=tail.strip())
