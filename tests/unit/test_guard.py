"""Guard checks for queries that are valid but do not mean what their author meant."""

from __future__ import annotations

import pytest


def test_swapped_locate_arguments_are_refused() -> None:
    """Seen live on real telemetry: LOCATE("vssadmin", process.command_line) > 0 is true for
    every event with an EMPTY command line, and a hunt reported 53 system processes."""
    from ogar.guard import esql_inspect
    from ogar.guard.policy import SuspectQuery, check_esql_pitfalls

    bad = 'FROM logs-* | WHERE LOCATE("vssadmin", process.command_line) > 0 | LIMIT 5'
    with pytest.raises(SuspectQuery, match="arguments swapped") as err:
        check_esql_pitfalls(esql_inspect.inspect(bad))
    assert 'process.command_line LIKE "*...*"' in str(err.value)
    nested = (
        'FROM logs-* | EVAL h = CASE(LOCATE("delete shadows", process.command_line) > 0, 1, 0) '
        "| STATS n = SUM(h)"
    )
    with pytest.raises(SuspectQuery):
        check_esql_pitfalls(esql_inspect.inspect(nested))
    for fine in (
        'FROM logs-* | WHERE LOCATE(process.command_line, "vssadmin") > 0',
        'FROM logs-* | WHERE process.command_line LIKE "*vssadmin*"',
        'FROM logs-* | EVAL p = LOCATE("abc", "b")',  # two literals: odd, but not this mistake
    ):
        check_esql_pitfalls(esql_inspect.inspect(fine))
