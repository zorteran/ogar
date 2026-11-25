"""Static query policy: which ES|QL commands may run at all (allowlist, not denylist).

Anything not listed is rejected. ``ROW`` and ``SHOW`` do not read scoped data; ``ENRICH`` reads
enrich-policy indices that are not part of an operation scope; unknown or future commands are
rejected until someone reviews them and adds them here.
"""

from __future__ import annotations

from ogar.guard.esql_inspect import EsqlInfo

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
