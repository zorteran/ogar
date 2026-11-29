from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

import pytest
from typer.testing import CliRunner

from ogar.cli.main import app
from ogar.evals.golden import (
    GoldenHunt,
    HuntAggregate,
    HuntScore,
    aggregate,
    compare,
    finding_techniques,
    judge,
    load_baseline,
    load_golden,
    make_baseline,
    new_hunts,
    render_aggregate,
    render_comparison,
    render_failures,
    render_spread,
    save_baseline,
    select_hunts,
    write_results,
)

ROOT = Path(__file__).resolve().parents[2]


def score(
    hunt_id: str = "h1",
    *,
    passed: bool = True,
    tokens: int = 1000,
    recall: float = 1.0,
    error: str | None = None,
    forced: bool = False,
) -> HuntScore:
    return HuntScore(
        id=hunt_id,
        passed=passed,
        verdict_ok=passed,
        recall=recall,
        gap_ok=True,
        verdicts=["supported"],
        findings=1,
        queries=4,
        queries_rejected=1,
        rejected_ratio=0.25,
        prompt_tokens=tokens - 100,
        completion_tokens=100,
        invalid_tool_calls=0,
        planner_wakes=2,
        seconds=10.0,
        forced_close=forced,
        mission_id="m",
        error=error,
    )


def hunt(**kw: object) -> GoldenHunt:
    base: dict[str, object] = {"id": "h", "title": "t", "input": "i", "expect_verdict": "supported"}
    return GoldenHunt.model_validate(base | kw)


def test_aggregate_statistics() -> None:
    scores = [
        score("a", tokens=1000),
        score("a", passed=False, tokens=3000, recall=0.5, error="boom", forced=True),
        score("b", tokens=500),
    ]
    a, b = aggregate(scores)
    assert (a.id, a.runs, a.pass_rate, a.verdict_ok_rate) == ("a", 2, 0.5, 0.5)
    assert a.mean_recall == 0.75
    assert (a.mean_tokens, a.min_tokens, a.max_tokens) == (2000.0, 1000, 3000)
    assert (a.mean_queries, a.mean_rejected_ratio, a.mean_seconds) == (4.0, 0.25, 10.0)
    assert (a.forced_close, a.errors) == (1, 1)
    assert b.runs == 1 and b.pass_rate == 1.0
    assert a.verdict_spread == {"supported": 2}
    assert a.technique_spread == {}
    assert (a.findings_min, a.findings_max) == (1, 1)
    assert "a" in render_aggregate([a, b])


def test_spread_keeps_duplicate_verdicts_and_counts_a_technique_once_per_run() -> None:
    scores = [
        score("wmi").model_copy(
            update={"techniques": ["T1047"], "findings": 1, "verdicts": ["supported"]}
        ),
        score("wmi", passed=False).model_copy(
            update={
                "techniques": ["T1047", "T1021.002"],
                "findings": 3,
                "verdicts": ["supported", "inconclusive"],
            }
        ),
        score("wmi").model_copy(
            update={
                "techniques": ["T1047", "T1047"],
                "findings": 2,
                "verdicts": ["supported", "supported"],
            }
        ),
        score("wmi", passed=False).model_copy(
            update={"techniques": [], "findings": 0, "verdicts": []}
        ),
    ]
    (got,) = aggregate(scores)
    assert got.verdict_spread == {
        "supported": 1,
        "inconclusive+supported": 1,
        "supported+supported": 1,
        "none": 1,
    }
    assert got.technique_spread == {"T1021.002": 1, "T1047": 3}
    assert (got.findings_min, got.findings_max) == (0, 3)
    text = render_spread([got])
    assert "supported 1/4" in text
    assert "T1047 3/4" in text
    assert "T1021.002 1/4" in text
    assert "0-3" in text
    assert f"{got.min_tokens}-{got.max_tokens}" in text


def test_finding_techniques_reads_only_labelled_strings() -> None:
    assert finding_techniques(
        [
            {"technique_ids": ["t1047", " T1047 ", "T1021.002"]},
            {"technique_ids": "T1047"},
            {},
            {"technique_ids": [None, "", "t1003.001"]},
        ]
    ) == ["T1003.001", "T1021.002", "T1047"]


def test_compare_pass_rate_regression() -> None:
    base = make_baseline(aggregate([score("a"), score("a")]), "m", 2)
    cur = aggregate([score("a"), score("a", passed=False)])
    regs = compare(cur, base)
    assert [(r.hunt, r.kind) for r in regs] == [("a", "pass_rate")]
    assert not regs[0].is_warning
    assert compare(cur, base, pass_rate_tolerance=0.5) == []


def test_compare_token_regression_is_warning() -> None:
    base = make_baseline(aggregate([score("a", tokens=1000)]), "m", 1)
    assert compare(aggregate([score("a", tokens=1200)]), base) == []
    regs = compare(aggregate([score("a", tokens=1300)]), base)
    assert [(r.kind, r.is_warning) for r in regs] == [("tokens", True)]
    assert compare(aggregate([score("a", tokens=1300)]), base, token_tolerance=0.5) == []
    # fewer tokens is never a regression
    assert compare(aggregate([score("a", tokens=100)]), base) == []


def test_compare_new_and_missing_hunts() -> None:
    base = make_baseline(aggregate([score("a"), score("gone")]), "m", 1)
    cur = aggregate([score("a"), score("fresh")])
    assert new_hunts(cur, base) == ["fresh"]
    # filtered run: a baseline hunt that was not run is not a regression
    assert compare(cur, base) == []
    regs = compare(cur, base, check_missing=True)
    assert [(r.hunt, r.kind) for r in regs] == [("gone", "missing")]
    text = render_comparison(cur, base, regs)
    assert "new" in text and "REGRESSION gone" in text


def test_baseline_round_trip(tmp_path: Path) -> None:
    aggs = aggregate([score("a"), score("b", tokens=2000)])
    path = tmp_path / "sub" / "baseline.json"
    save_baseline(make_baseline(aggs, "qwen", 3), path)
    loaded = load_baseline(path)
    assert (loaded.model, loaded.repeat) == ("qwen", 3)
    assert list(loaded.hunts.values()) == aggs
    assert compare(aggs, loaded, check_missing=True) == []


def test_write_results_stores_aggregates(tmp_path: Path) -> None:
    import json

    path = write_results([score("a")], tmp_path, "qwen")
    data = json.loads(path.read_text())
    assert data["aggregates"][0]["id"] == "a" and data["scores"][0]["id"] == "a"


def test_judge_reasons() -> None:
    h = hunt(
        expect_entities=["ws-07", "powershell"],
        forbid_verdicts=["refuted"],
        expect_gap=True,
        expect_gap_kinds=["host_coverage"],
    )
    verdict_ok, recall, gap_ok, reasons = judge(
        h, verdicts=["refuted"], haystack="ws-07 only", gap_kinds=["other"], error="llm down"
    )
    assert not verdict_ok and not gap_ok and recall == 0.5
    text = "\n".join(reasons)
    for needle in (
        "missing entities: powershell",
        "forbidden verdict present: refuted",
        "verdict mismatch",
        "missing gap kind: host_coverage",
        "error: llm down",
    ):
        assert needle in text
    ok = judge(hunt(), verdicts=["supported"], haystack="", gap_kinds=[], error=None)
    assert ok == (True, 1.0, True, [])


def test_judge_missing_gap_and_gap_kinds() -> None:
    h = hunt(expect_verdict="inconclusive", expect_gap=True, expect_gap_kinds=["host_coverage"])
    _, _, gap_ok, reasons = judge(
        h, verdicts=["inconclusive"], haystack="", gap_kinds=[], error=None
    )
    assert not gap_ok and any(r.startswith("missing gap:") for r in reasons)
    _, _, gap_ok, _ = judge(
        h, verdicts=["inconclusive"], haystack="", gap_kinds=["host_coverage", "other"], error=None
    )
    assert gap_ok
    # kinds are checked even when expect_gap is false
    h2 = hunt(expect_gap_kinds=["field"])
    assert not judge(h2, verdicts=["supported"], haystack="", gap_kinds=[], error=None)[2]


def test_render_failures_lists_reasons() -> None:
    bad = score("a", passed=False).model_copy(update={"reasons": ["verdict mismatch: x"]})
    text = render_failures([score("ok"), bad])
    assert (
        "FAIL a" in text and "verdict mismatch: x" in text and "ok" not in text.replace("FAIL", "")
    )
    assert render_failures([score("ok")]) == ""


def test_golden_yaml_loads() -> None:
    hunts = load_golden(ROOT / "evals" / "golden_hunts.yaml")
    assert len(hunts) == 13
    ids = [h.id for h in hunts]
    assert len(set(ids)) == len(ids)
    assert all(h.tags for h in hunts)
    by_id = {h.id: h for h in hunts}
    assert by_id["neg-host-schtasks-envwide"].expect_gap_kinds == ["host_coverage"]
    assert by_id["neg-host-schtasks-ws01"].expect_verdict == "refuted"
    assert "wyłącznie na hoście ws-01" in by_id["neg-host-schtasks-ws01"].input
    assert {h.id for h in hunts if "negative" in h.tags} == {
        "no-visibility-smb-lateral",
        "neg-net-ssh-bruteforce",
        "neg-host-schtasks-envwide",
        "neg-host-schtasks-envwide-fact",
        "neg-host-schtasks-ws01",
    }
    assert [h.id for h in select_hunts(hunts, tags=["gap"])] == [
        "no-visibility-smb-lateral",
        "neg-host-schtasks-envwide",
        "neg-host-schtasks-envwide-fact",
        "gap-kerberoasting",
    ]
    # the same scenario with and without the analyst fact (ADR-016)
    with_fact = by_id["neg-host-schtasks-envwide-fact"]
    without = by_id["neg-host-schtasks-envwide"]
    assert [h.id for h in select_hunts(hunts, tags=["knowledge"])] == [with_fact.id]
    assert with_fact.input == without.input
    assert (with_fact.expect_verdict, with_fact.expect_gap_kinds, with_fact.forbid_verdicts) == (
        without.expect_verdict,
        without.expect_gap_kinds,
        without.forbid_verdicts,
    )
    assert [(f.subject_kind.value, f.subject, f.role.value) for f in with_fact.facts] == [
        ("process", "inventory.ps1", "other")
    ] and not without.facts
    assert [h.id for h in select_hunts(hunts, only=["gap-kerberoasting"], tags=["gap"])] == [
        "gap-kerberoasting"
    ]
    # techniques the playbook library does not cover; a playbook technique must not carry the tag
    assert {h.id for h in hunts if "no-playbook" in h.tags} == {
        "net-c2-beaconing",
        "net-dns-tunnelling",
        "no-visibility-smb-lateral",
        "host-clear-eventlogs",
        "host-wmi-lateral",
    }
    wmi = by_id["host-wmi-lateral"]
    assert wmi.expect_verdict == "supported"
    assert wmi.expect_entities == ["ws-02", "WmiPrvSE"]
    goad = {h.id: h for h in load_golden(ROOT / "evals" / "golden_goad.yaml")}
    assert "no-playbook" in goad["goad-lateral-wmi"].tags
    assert "hard" in goad["goad-lateral-wmi"].tags
    assert "no-playbook" not in goad["goad-password-spray"].tags
    assert "no-playbook" not in goad["goad-chain-lateral-kerberoast"].tags


def test_eval_cli_options() -> None:
    result = CliRunner().invoke(
        app, ["eval", "--help"], env={"COLUMNS": "200", "NO_COLOR": "1", "TERM": "dumb"}
    )
    assert result.exit_code == 0
    for opt in ("--repeat", "--tag", "--baseline", "--save-baseline", "--no-compare"):
        assert opt in result.output
    assert "spread" in result.output


def _load_lab_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "seed_host_events", ROOT / "lab" / "seed_host_events.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("seed", [11, 3])
def test_seed_plants_new_events_and_no_schtasks(seed: int) -> None:
    docs = _load_lab_module().build(seed)
    procs = [d for _, d in docs if d["event"]["dataset"] == "endpoint.events.process"]
    reg = [d for d in procs if d["process"]["name"] == "reg.exe"]
    assert len(reg) == 1 and reg[0]["host"]["name"] == "ws-11"
    assert "CurrentVersion\\Run /v OneDriveSync" in reg[0]["process"]["command_line"]
    assert reg[0]["process"]["parent"]["name"] == "cmd.exe"
    wev = sorted(
        (d for d in procs if d["process"]["name"] == "wevtutil.exe"), key=lambda d: d["@timestamp"]
    )
    assert [d["process"]["command_line"] for d in wev] == [
        "wevtutil cl Security",
        "wevtutil cl System",
    ]
    assert {d["host"]["name"] for d in wev} == {"srv-02"}
    wmi = [d for d in procs if d["process"]["parent"]["name"] == "WmiPrvSE.exe"]
    assert len(wmi) == 1 and wmi[0]["host"]["name"] == "ws-02"
    assert wmi[0]["process"]["name"] == "whoami.exe"
    blob = " ".join(
        f"{d['process']['name']} {d['process'].get('command_line', '')}".lower() for d in procs
    )
    assert "schtasks" not in blob and "taskschd" not in blob


def test_inventory_file_parses() -> None:
    from ogar.dco.inventory import parse_hosts

    hosts = parse_hosts((ROOT / "lab" / "inventory.txt").read_text())
    assert hosts == ["srv-02", "srv-03", "ws-01", "ws-02", "ws-07", "ws-11", "ws-15"]


def test_new_tokens_is_derived_and_baseline_meaning_unchanged() -> None:
    s = score("a", tokens=1000).model_copy(update={"cached_tokens": 600})
    assert s.new_tokens == 1000 - 600
    (agg,) = aggregate([s])
    assert agg.mean_tokens == 1000 and agg.mean_new_tokens == 400
    dropped = {
        "mean_new_tokens",
        "verdict_spread",
        "technique_spread",
        "findings_min",
        "findings_max",
    }
    old = {k: v for k, v in agg.model_dump().items() if k not in dropped}
    loaded = HuntAggregate.model_validate(old)
    assert loaded.mean_new_tokens == 0.0
    assert loaded.verdict_spread == {} and loaded.technique_spread == {}
    assert (loaded.findings_min, loaded.findings_max) == (0, 0)
