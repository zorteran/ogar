"""Which source a detection is written for when the analyst names none."""

from __future__ import annotations

from ogar.db.models import QueryLedgerRow
from ogar.detection.engineer import _evidence_source


def row(source: str | None, backend: str = "elastic") -> QueryLedgerRow:
    return QueryLedgerRow(source=source, backend=backend)


def test_evidence_on_one_non_primary_source_wins() -> None:
    rows = [row("sensors"), row("sensors"), row("default", "arkime")]
    assert _evidence_source(rows, ["default", "sensors"], "default") == "sensors"


def test_majority_then_primary_on_a_tie() -> None:
    scope = ["default", "a", "b"]
    assert _evidence_source([row("a"), row("b"), row("b")], scope, "default") == "b"
    assert _evidence_source([row("a"), row("default")], scope, "default") == "default"
    assert _evidence_source([row("b"), row("a")], scope, "default") == "a"


def test_no_usable_evidence_falls_back_to_primary() -> None:
    scope = ["default", "sensors"]
    assert _evidence_source([], scope, "default") == "default"
    assert _evidence_source([row(None), row("gone")], scope, "default") == "default"
