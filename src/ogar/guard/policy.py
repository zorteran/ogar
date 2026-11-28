"""Static query policy: which ES|QL commands may run at all (allowlist, not denylist).

Anything not listed is rejected. ``ROW`` and ``SHOW`` do not read scoped data; ``ENRICH`` reads
enrich-policy indices that are not part of an operation scope; unknown or future commands are
rejected until someone reviews them and adds them here.
"""

from __future__ import annotations

from collections.abc import Container

from ogar.guard.esql_inspect import EsqlInfo
from ogar.guard.multi_value import advice, find_unsafe

SOURCE_COMMANDS = frozenset({"FROM", "TS"})

PROCESSING_COMMANDS = frozenset(
    {
        "WHERE", "EVAL", "STATS", "INLINESTATS", "KEEP", "DROP", "RENAME", "SORT", "LIMIT",
        "DISSECT", "GROK", "MV_EXPAND", "LOOKUP JOIN", "CHANGE_POINT", "SAMPLE",
    }
)  # fmt: skip

EXPLICITLY_DENIED = {
    "ROW": "ROW does not read operation data",
    "SHOW": "SHOW exposes cluster metadata, not operation data",
    "ENRICH": "ENRICH reads enrich-policy indices outside the operation scope",
    "EXPLAIN": "EXPLAIN is not needed by agents",
}


class PolicyViolation(Exception):
    pass


def check_esql_policy(info: EsqlInfo) -> None:
    source = info.commands[0].name
    if source in EXPLICITLY_DENIED:
        raise PolicyViolation(f"{source}: {EXPLICITLY_DENIED[source]}")
    if source not in SOURCE_COMMANDS:
        raise PolicyViolation(f"query must start with FROM or TS, not {source}")
    for cmd in info.commands[1:]:
        if cmd.name in EXPLICITLY_DENIED:
            raise PolicyViolation(f"{cmd.name}: {EXPLICITLY_DENIED[cmd.name]}")
        if cmd.name not in PROCESSING_COMMANDS:
            raise PolicyViolation(f"command {cmd.name} is not on the allowlist")


class SuspectQuery(Exception):
    """The query is valid ES|QL but almost certainly does not mean what its author meant."""


def check_esql_pitfalls(info: EsqlInfo, learned_multi_valued: Container[str] = ()) -> None:
    """Refuse constructs that silently match the wrong rows.

    ``LOCATE(string, substring)``: with the arguments swapped - ``LOCATE("needle", field)`` -
    the call looks for the FIELD inside the literal. It returns 0 for almost every row and 1
    for every row whose field is an empty string, so a hunt "finds" all processes without a
    command line (seen live: 53 system processes reported as shadow-copy deletion).

    ``==`` / ``!=`` / ``IN`` / ``LIKE`` / ``RLIKE`` on a field that can hold several values
    (``event.action`` of Elastic Defend, ``related.ip``, ...): the engine turns the comparison
    into null and the row silently disappears, so a real event reads as "0 rows"."""
    unsafe = find_unsafe(info, learned_multi_valued)
    if unsafe is not None:
        raise SuspectQuery(advice(unsafe))
    for cmd in info.commands:
        toks = cmd.tokens
        for i in range(len(toks) - 4):
            if (
                toks[i].kind == "ident"
                and toks[i].text.upper() == "LOCATE"
                and toks[i + 1].text == "("
                and toks[i + 2].kind == "string"
                and toks[i + 3].text == ","
                and toks[i + 4].kind in ("ident", "quoted_ident")
            ):
                field = toks[i + 4].text
                raise SuspectQuery(
                    f"LOCATE({toks[i + 2].text}, {field}) has its arguments swapped: the text to "
                    f'search in comes first. Write {field} LIKE "*...*" (or LOCATE({field}, '
                    f"{toks[i + 2].text}) > 0)."
                )
