"""Lightweight, deterministic inspection of ES|QL text.

This is *not* a full parser. It extracts exactly what the guard needs before a query is
allowed near a backend:

* the pipeline commands (to apply a command allowlist),
* the index targets of ``FROM`` / ``TS`` / ``LOOKUP JOIN`` (to apply the operation scope),
* the identifiers that look like field references (to pre-check them against field_caps).

Field extraction is a heuristic; the authoritative check is the backend dry-run.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


class EsqlSyntaxError(ValueError):
    pass


@dataclass(frozen=True)
class Token:
    kind: str  # ident | quoted_ident | string | number | op | param
    text: str
    start: int = 0
    end: int = 0


@dataclass(frozen=True)
class Command:
    name: str  # upper-case, e.g. "FROM", "WHERE", "LOOKUP JOIN"
    tokens: tuple[Token, ...]  # tokens after the command name
    raw: str


@dataclass
class EsqlInfo:
    commands: list[Command]
    targets: list[str] = field(default_factory=list)
    referenced_fields: set[str] = field(default_factory=set)
    defined_names: set[str] = field(default_factory=set)

    @property
    def source(self) -> str:
        return self.commands[0].name


_TOKEN_RE = re.compile(
    r"""
    (?P<ws>\s+)
  | (?P<line_comment>//[^\n]*)
  | (?P<block_comment>/\*.*?\*/)
  | (?P<tstring>\"\"\".*?\"\"\")
  | (?P<string>"(?:\\.|[^"\\])*")
  | (?P<quoted_ident>`(?:``|[^`])+`)
  | (?P<param>\?[A-Za-z_0-9]*)
  | (?P<number>\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)
  | (?P<ident>[A-Za-z_@*][A-Za-z0-9_@.*]*)
  | (?P<op>::|==|!=|<=|>=|=~|[|(),=<>+\-*/%\[\]{}:.;])
    """,
    re.VERBOSE | re.DOTALL,
)

_KEYWORDS = {
    "AND", "OR", "NOT", "IN", "LIKE", "RLIKE", "IS", "NULL", "TRUE", "FALSE", "ASC", "DESC",
    "NULLS", "FIRST", "LAST", "BY", "AS", "ON", "WITH", "METADATA", "WHERE",
}  # fmt: skip

_TIME_UNITS = {
    "ms", "millisecond", "milliseconds", "s", "sec", "second", "seconds", "m", "min", "minute",
    "minutes", "h", "hour", "hours", "d", "day", "days", "w", "week", "weeks", "mo", "month",
    "months", "q", "quarter", "quarters", "y", "yr", "year", "years",
}  # fmt: skip

_DISSECT_KEY = re.compile(r"%\{[+?*&]?([A-Za-z_@][\w.@]*)(?:->)?\}")
_GROK_KEY = re.compile(r"%\{\w+:([A-Za-z_@][\w.@\]\[]*)(?::\w+)?\}")
_NAMED_GROUP = re.compile(r"\(\?<([A-Za-z_]\w*)>")


def tokenize(text: str) -> list[Token]:
    tokens: list[Token] = []
    pos = 0
    while pos < len(text):
        m = _TOKEN_RE.match(text, pos)
        if m is None:
            raise EsqlSyntaxError(f"unexpected character {text[pos]!r} at offset {pos}")
        pos = m.end()
        kind = m.lastgroup
        assert kind is not None
        if kind in ("ws", "line_comment", "block_comment"):
            continue
        if kind == "tstring":
            kind = "string"
        tokens.append(Token(kind, m.group(), m.start(), m.end()))
    return tokens


def _split_commands(tokens: list[Token]) -> list[list[Token]]:
    parts: list[list[Token]] = [[]]
    for tok in tokens:
        if tok.kind == "op" and tok.text == "|":
            parts.append([])
        else:
            parts[-1].append(tok)
    return parts


def _unquote(tok: Token) -> str:
    if tok.kind == "quoted_ident":
        return tok.text[1:-1].replace("``", "`")
    if tok.kind == "string":
        return tok.text[3:-3] if tok.text.startswith('"""') else tok.text[1:-1]
    return tok.text


def _command_name(toks: list[Token]) -> tuple[str, list[Token]]:
    if not toks or toks[0].kind != "ident":
        raise EsqlSyntaxError("empty or malformed pipeline command")
    name = toks[0].text.upper()
    rest = toks[1:]
    if name == "LOOKUP" and rest and rest[0].text.upper() == "JOIN":
        return "LOOKUP JOIN", rest[1:]
    if name in ("LEFT", "RIGHT", "FULL", "INNER") and rest and rest[0].text.upper() == "JOIN":
        return f"{name} JOIN", rest[1:]
    return name, rest


_TARGET_OK = re.compile(r"^-?(?:[A-Za-z0-9_.\-*]+:)?[A-Za-z0-9_.\-*]+$")


def _source_targets(toks: tuple[Token, ...]) -> list[str]:
    """Index targets of FROM/TS. Unquoted names are re-joined from adjacent tokens."""
    targets: list[str] = []
    current = ""
    last_end: int | None = None

    def flush() -> None:
        nonlocal current, last_end
        for part in current.split(","):
            if part.strip():
                targets.append(part.strip())
        current, last_end = "", None

    for tok in toks:
        if tok.kind == "ident" and tok.text.upper() == "METADATA":
            break
        if tok.kind == "op" and tok.text == ",":
            flush()
            continue
        if last_end is not None and tok.start != last_end:
            raise EsqlSyntaxError("whitespace inside an index name in the source command")
        current += _unquote(tok) if tok.kind in ("quoted_ident", "string") else tok.text
        last_end = tok.end
    flush()
    if not targets:
        raise EsqlSyntaxError("source command names no index")
    for target in targets:
        if not _TARGET_OK.match(target):
            raise EsqlSyntaxError(f"unsupported index expression {target!r}")
    return targets


def _is_field_like(tok: Token) -> bool:
    return tok.kind in ("ident", "quoted_ident")


def _collect(cmd: Command, info: EsqlInfo) -> None:
    toks = cmd.tokens
    if cmd.name in ("DISSECT", "GROK"):
        pattern = _DISSECT_KEY if cmd.name == "DISSECT" else _GROK_KEY
        for tok in toks:
            if tok.kind == "string":
                info.defined_names.update(pattern.findall(_unquote(tok)))
                info.defined_names.update(_NAMED_GROUP.findall(_unquote(tok)))
    in_metadata = False
    for i, tok in enumerate(toks):
        if not _is_field_like(tok):
            continue
        prev = toks[i - 1] if i > 0 else None
        nxt = toks[i + 1] if i + 1 < len(toks) else None
        name = _unquote(tok)
        upper = name.upper()
        if tok.kind == "ident":
            if upper == "METADATA":
                in_metadata = True
                continue
            if nxt is not None and nxt.text == "=" and cmd.name != "WHERE":
                info.defined_names.add(name)  # `last = MAX(x)`: a name, even if keyword-like
                continue
            if upper in _KEYWORDS:
                continue
            if nxt is not None and nxt.text == "(":
                continue  # function call
            if prev is not None and prev.text == "::":
                continue  # type cast
            if prev is not None and prev.kind == "number" and name.lower() in _TIME_UNITS:
                continue  # time span literal
            if "*" in name:
                continue  # wildcard in KEEP/DROP
        if in_metadata or name.startswith("_"):
            continue  # metadata fields (_index, _id, ...)
        # definitions: `x = expr` (EVAL/STATS/...), `old AS new` (RENAME), `expr AS name`
        if nxt is not None and nxt.text == "=" and cmd.name not in ("WHERE",):
            info.defined_names.add(name)
            continue
        if prev is not None and prev.kind == "ident" and prev.text.upper() == "AS":
            info.defined_names.add(name)
            continue
        info.referenced_fields.add(name)


def inspect(text: str) -> EsqlInfo:
    """Tokenize and summarise an ES|QL query. Raises :class:`EsqlSyntaxError`."""
    tokens = tokenize(text)
    if not tokens:
        raise EsqlSyntaxError("empty query")
    commands: list[Command] = []
    for part in _split_commands(tokens):
        name, rest = _command_name(part)
        commands.append(Command(name, tuple(rest), " ".join(t.text for t in part)))
    info = EsqlInfo(commands=commands)
    first = commands[0]
    if first.name in ("FROM", "TS"):
        info.targets.extend(_source_targets(first.tokens))
    for cmd in commands[1:]:
        if cmd.name.endswith("JOIN"):
            on = [i for i, t in enumerate(cmd.tokens) if t.text.upper() == "ON"]
            if not on:
                raise EsqlSyntaxError("JOIN without ON")
            info.targets.extend(_source_targets(cmd.tokens[: on[0]]))
            join_fields = cmd.tokens[on[0] + 1 :]
            _collect(Command(cmd.name, tuple(join_fields), cmd.raw), info)
        else:
            _collect(cmd, info)
    # names produced by the query itself are not backend fields
    info.referenced_fields -= info.defined_names
    return info
