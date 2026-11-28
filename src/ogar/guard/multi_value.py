"""Comparisons on multi-valued fields: valid ES|QL that silently drops rows.

In ES|QL ``event.action == "start"`` on a document whose ``event.action`` holds
``["end", "start"]`` evaluates to null (the engine only warns), so the row vanishes and the query
answers "0 rows" for something that is there. ``MV_CONTAINS(f, "x")`` / ``MATCH(f, "x")`` see every
value. This module finds the unsafe comparisons so the guard can refuse them up front.

Heuristic by design (ADR-004): it works on tokens, so a field name inside a string literal never
matches. It only knows fields that are arrays by definition in ECS (``KNOWN_MULTI_VALUED``) plus
fields the SIEM itself reported (:func:`fields_in_expression`, learned by the query service).
"""

from __future__ import annotations

from collections.abc import Container, Iterator
from dataclasses import dataclass

from ogar.guard.esql_inspect import (
    Command,
    EsqlInfo,
    EsqlSyntaxError,
    Token,
    tokenize,
)

#: ECS fields that are arrays by definition and occur in OGAR's prompts and queries. One place.
KNOWN_MULTI_VALUED: frozenset[str] = frozenset(
    {
        "event.type",
        "event.category",
        "event.action",
        "related.ip",
        "related.user",
        "related.hosts",
        "related.hash",
        "dns.answers.data",
        "dns.resolved_ip",
        "tags",
        "process.args",
        "host.ip",
        "host.mac",
        "threat.technique.id",
        "kibana.alert.rule.threat.technique.id",
    }
)

_COMPARE_OPS = {"==", "!="}
_COMPARE_WORDS = {"IN", "LIKE", "RLIKE"}
_NOT_FIELDS = _COMPARE_WORDS | {"NOT", "AND", "OR", "IS", "NULL", "TRUE", "FALSE"}


@dataclass(frozen=True)
class Comparison:
    field: str
    op: str  # "==", "!=", "IN", "LIKE", "RLIKE" (upper-case)
    negated: bool
    #: first string literal on the other side, when there is one
    literal: str | None


def _unquote_field(tok: Token) -> str:
    return tok.text[1:-1].replace("``", "`") if tok.kind == "quoted_ident" else tok.text


def _literal(tok: Token) -> str:
    return tok.text[3:-3] if tok.text.startswith('"""') else tok.text[1:-1]


def comparisons(tokens: tuple[Token, ...] | list[Token]) -> Iterator[Comparison]:
    """Every ``field <op> ...`` / ``"x" == field`` in a token run, whatever the field."""
    n = len(tokens)
    for i, tok in enumerate(tokens):
        if tok.kind not in ("ident", "quoted_ident"):
            continue
        if tok.kind == "ident" and tok.text.upper() in _NOT_FIELDS:
            continue
        if i + 1 < n and tokens[i + 1].text == "(":
            continue  # function call
        if i > 0 and tokens[i - 1].text == "::":
            continue  # type name of a cast
        j = i + 1
        negated = False
        if j < n and tokens[j].kind == "ident" and tokens[j].text.upper() == "NOT":
            negated, j = True, j + 1
        nxt = tokens[j] if j < n else None
        field = _unquote_field(tok)
        if nxt is not None and not negated and nxt.kind == "op" and nxt.text in _COMPARE_OPS:
            lit = tokens[j + 1] if j + 1 < n and tokens[j + 1].kind == "string" else None
            yield Comparison(field, nxt.text, nxt.text == "!=", _literal(lit) if lit else None)
        elif nxt is not None and nxt.kind == "ident" and nxt.text.upper() in _COMPARE_WORDS:
            lit = next((t for t in tokens[j + 1 : j + 6] if t.kind == "string"), None)
            yield Comparison(field, nxt.text.upper(), negated, _literal(lit) if lit else None)
        elif (
            i > 1
            and tokens[i - 1].text in _COMPARE_OPS
            and tokens[i - 1].kind == "op"
            and tokens[i - 2].kind == "string"
        ):
            # literal on the left: `"start" == event.action`
            op = tokens[i - 1].text
            yield Comparison(field, op, op == "!=", _literal(tokens[i - 2]))


def _assigned(cmd: Command) -> set[str]:
    """Names a command (re)defines: from then on they hold new, single values (or were
    expanded by MV_EXPAND), so comparing them is safe."""
    toks = cmd.tokens
    out: set[str] = set()
    for i, tok in enumerate(toks):
        if tok.kind not in ("ident", "quoted_ident"):
            continue
        nxt = toks[i + 1] if i + 1 < len(toks) else None
        prev = toks[i - 1] if i > 0 else None
        after_as = prev is not None and prev.kind == "ident" and prev.text.upper() == "AS"
        if (nxt is not None and nxt.text == "=") or after_as:
            out.add(_unquote_field(tok))
    if cmd.name == "MV_EXPAND":
        out.update(_unquote_field(t) for t in toks if t.kind in ("ident", "quoted_ident"))
    if cmd.name in ("STATS", "INLINESTATS"):
        by = [i for i, t in enumerate(toks) if t.kind == "ident" and t.text.upper() == "BY"]
        if by:
            out.update(
                _unquote_field(t) for t in toks[by[0] + 1 :] if t.kind in ("ident", "quoted_ident")
            )
    return out


def find_unsafe(info: EsqlInfo, learned: Container[str] = ()) -> Comparison | None:
    """First comparison on a multi-valued field that is not made safe earlier in the pipe."""
    safe: set[str] = set()
    for cmd in info.commands[1:]:
        for cmp in comparisons(cmd.tokens):
            if cmp.field in safe:
                continue
            if cmp.field in KNOWN_MULTI_VALUED or cmp.field in learned:
                return cmp
        safe |= _assigned(cmd)
    return None


def advice(cmp: Comparison) -> str:
    """The rejection reason: what is wrong and the exact rewrite."""
    f = cmp.field
    lit = cmp.literal if cmp.literal is not None else "..."
    if cmp.op in _COMPARE_OPS:
        shown = f'{f} {cmp.op} "{lit}"'
    else:
        shown = f"{f} {'NOT ' if cmp.negated else ''}{cmp.op} ..."
    if cmp.op in ("LIKE", "RLIKE"):
        fix = (
            f'Write MV_CONCAT({f}, "|") {cmp.op} "..." (all values joined), or MATCH({f}, "{lit}") '
            "for an exact value, or use find_events."
        )
    elif cmp.op == "IN":
        fix = f'Write MV_CONTAINS({f}, "{lit}") for each value (OR them), or use find_events.'
    elif cmp.negated:
        fix = f'Write NOT MV_CONTAINS({f}, "{lit}") or NOT MATCH({f}, "{lit}"), or use find_events.'
    else:
        fix = f'Write MV_CONTAINS({f}, "{lit}") or MATCH({f}, "{lit}"), or use find_events.'
    return f"field {f} can hold several values: '{shown}' silently drops such rows. {fix}"


def fields_in_expression(expr: str) -> list[str]:
    """Field names a SIEM warning put under ``evaluation of [<expr>]`` (compared fields only)."""
    try:
        tokens = tokenize(expr)
    except EsqlSyntaxError:
        return []
    return sorted({c.field for c in comparisons(tokens)})
