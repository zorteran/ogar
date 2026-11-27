"""Length caps on what agents write: the schema shows them and the loop turns an overrun
into an error the model can fix, not into a silently cut record."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from ogar.agents import roles, worker_tools
from ogar.agents.loop import _format_validation


@pytest.mark.parametrize(
    ("model", "field", "cap", "extra"),
    [
        (worker_tools.ObservationArgs, "text", worker_tools.OBSERVATION_CHARS,
         {"ledger_id": "abcd1234", "stance": "supports"}),
        (worker_tools.FindingArgs, "description", worker_tools.FINDING_CHARS,
         {"title": "t", "severity": "low", "observation_ids": ["a"]}),
        (worker_tools.GapArgs, "description", worker_tools.NOTE_CHARS, {"missing": "field"}),
        (worker_tools.LeadArgs, "text", worker_tools.NOTE_CHARS, {}),
        (worker_tools.FinishArgs, "outcome", worker_tools.OUTCOME_CHARS, {}),
        (roles.AssignIntentArgs, "description", roles.INTENT_CHARS,
         {"hypothesis_id": "abcd1234", "profile": "network"}),
        (roles.ConcludeArgs, "reason", roles.REASON_CHARS,
         {"hypothesis_id": "abcd1234", "verdict": "refuted"}),
        (roles.CloseArgs, "summary", roles.SUMMARY_CHARS, {}),
    ],
)  # fmt: skip
def test_caps_are_in_the_schema_and_enforced(
    model: type, field: str, cap: int, extra: dict[str, object]
) -> None:
    schema = model.model_json_schema()["properties"][field]  # type: ignore[attr-defined]
    assert schema["maxLength"] == cap  # the model is told the limit
    model.model_validate({**extra, field: "x" * cap})  # type: ignore[attr-defined]
    with pytest.raises(ValidationError) as err:
        model.model_validate({**extra, field: "x" * (cap + 1)})  # type: ignore[attr-defined]
    message = _format_validation(err.value)
    assert field in message and str(cap) in message and "call again" in message.lower()
