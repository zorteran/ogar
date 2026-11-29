"""Detection quality gates: dedup, description against the query, overlap, required bypasses."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from ogar.agents.deps import Deps
from ogar.detection.engineer import engineer_detection
from ogar.detection.models import ElasticRuleSpec
from ogar.detection.quality import (
    AlertCover,
    RuleCover,
    dedup_note,
    dedup_problems,
    description_problems,
    overlap,
)
from ogar.domain.models import Operation
from ogar.llm.client import ScriptedLLM, call
from tests.helpers import C2
from tests.unit.test_detection import GOOD_QUERY, _finding, _spec

BARE = (
    f'FROM logs-zeek* | WHERE destination.ip == "{C2}" | KEEP @timestamp, source.ip, destination.ip'
)
KEEPING = (
    f'FROM logs-zeek* METADATA _id, _index, _version | WHERE destination.ip == "{C2}" '
    "| KEEP @timestamp, host.name"
)


def test_non_aggregating_esql_must_keep_document_identity() -> None:
    assert dedup_problems(GOOD_QUERY) == []
    assert dedup_note(GOOD_QUERY) is None
    missing = dedup_problems(BARE)
    assert len(missing) == 1 and "_id" in missing[0] and "_version" in missing[0]
    dropped = dedup_problems(
        'FROM logs-* METADATA _id, _index, _version | WHERE host.name == "a" | DROP _id'
    )
    assert dropped and "_id" in dropped[0]
    kept_away = dedup_problems(KEEPING)
    assert kept_away and "_id" in kept_away[0] and "_index" in kept_away[0]
    assert (
        dedup_problems(
            'FROM logs-* METADATA _id, _index, _version | WHERE host.name == "a" | KEEP *'
        )
        == []
    )
    note = dedup_note("FROM logs-* | STATS n = COUNT(*) BY host.name")
    assert note is not None and "aggregating" in note
    assert dedup_problems("FROM logs-* | STATS n = COUNT(*) BY host.name") == []


def test_description_must_contain_only_signals_the_query_tests() -> None:
    assert description_problems("Periodic outbound connections", GOOD_QUERY, "esql") == []
    gaps = description_problems(
        "joins the rundll32.exe process and the lsass.dmp file",
        'FROM logs-* METADATA _id, _index, _version | WHERE process.name == "rundll32.exe"',
        "esql",
    )
    assert any("lsass.dmp" in item for item in gaps)
    assert any("file" in item and "process" in item for item in gaps)
    # the export form the review called out, named in the description, absent from the query
    export = description_problems(
        "rundll32.exe via comsvcs.dll, #24",
        'FROM logs-* | WHERE process.command_line LIKE "*minidump*"',
        "esql",
    )
    assert any("comsvcs.dll,#24" in item or "comsvcs.dll, #24" in item for item in export)
    assert (
        description_problems(
            "joins the rundll32.exe process and the lsass.dmp file",
            'FROM logs-* | WHERE process.name == "rundll32.exe" AND file.name == "lsass.dmp"',
            "esql",
        )
        == []
    )


def test_overlap_names_an_enabled_rule_and_an_alert_on_the_same_host() -> None:
    rules = [RuleCover("Credential Dumping via comsvcs", ("T1003.001",))]
    alerts = [
        AlertCover("Credential Dumping via comsvcs", "castelblack", ("T1003.001",), 2),
        AlertCover("Unrelated", "castelblack", ("T1110",), 9),
    ]
    checks, notes = overlap(["T1003.001"], ["castelblack"], rules, alerts)
    assert checks == ["overlap: existing coverage is listed in the notes"]
    assert any('enabled rule "Credential Dumping via comsvcs"' in note for note in notes)
    assert any("fired 2 time(s) on castelblack" in note for note in notes)
    assert all("Unrelated" not in note for note in notes)
    # a parent technique on the rule still covers the subtechnique
    parent_checks, parent_notes = overlap(
        ["T1003.001"], ["castelblack"], [RuleCover("Dump", ("T1003",))], []
    )
    assert parent_notes and "T1003" in parent_notes[0]
    assert "listed in the notes" in parent_checks[0]
    none_checks, none_notes = overlap(["T1003.001"], ["castelblack"], [], [])
    assert none_notes == [] and "no enabled rules" in none_checks[0]
    quiet, quiet_notes = overlap(["T1059"], ["ws-02"], rules, alerts)
    assert quiet_notes == [] and "none cover" in quiet[0]


def test_evasion_variants_are_required() -> None:
    raw = _spec().model_dump()
    raw.pop("evasion_variants")
    with pytest.raises(ValidationError):
        ElasticRuleSpec(**raw)
        blank = dict(_spec().model_dump())
        blank["evasion_variants"] = ["  ", ""]
        with pytest.raises(ValidationError):
            ElasticRuleSpec(**blank)


async def test_engineer_retries_a_dedup_gap_once(deps: Deps, operation: Operation) -> None:
    mission_id, finding = await _finding(deps, operation)
    deps.llm = ScriptedLLM(
        [
            call("propose_elastic_rule", **_spec(query=BARE).model_dump()),
            call("propose_elastic_rule", **_spec().model_dump()),
        ]
    )
    _, built = await engineer_detection(deps, operation, mission_id, finding)
    llm = deps.llm
    assert isinstance(llm, ScriptedLLM)
    feedback = [m["content"] for m in llm.calls[-1][1] if m["role"] == "tool"]
    assert "METADATA _id" in feedback[0]
    assert built.validation.ok
    assert any("evasion variants listed: 1" in check for check in built.validation.checks)
    assert any("no enabled rules" in check for check in built.validation.checks)
    assert (
        "Bypass variants" in built.files[f"triage/{built.slug}.md"]
        or "Sposoby obejścia" in (built.files[f"triage/{built.slug}.md"])
    )


async def test_engineer_keeps_a_candidate_whose_description_still_overclaims(
    deps: Deps, operation: Operation
) -> None:
    mission_id, finding = await _finding(deps, operation)
    over = _spec(description="joins the rundll32.exe process and the lsass.dmp file").model_dump()
    deps.llm = ScriptedLLM(
        [call("propose_elastic_rule", **over), call("propose_elastic_rule", **over)]
    )
    _, built = await engineer_detection(deps, operation, mission_id, finding)
    assert built.validation.ok is False
    assert any("lsass.dmp" in error for error in built.validation.errors)
    snap = await deps.hunt.snapshot(mission_id)
    (cand,) = snap.of("detection_candidate")
    assert cand.props["status"] == "draft"
