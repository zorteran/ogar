"""Golden-hunt evaluation harness.

A golden hunt is a mission input plus what a correct run must produce. The harness runs each
hunt end to end on the configured backend and LLM, and reports recall, verdict correctness,
query count, rejection rate, tokens and wall time.
"""

from __future__ import annotations

import json
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, computed_field, model_validator
from sqlalchemy import select

from ogar.agents import roles
from ogar.agents.deps import Deps
from ogar.agents.engine import run_mission
from ogar.agents.reporter import build_report, mission_usage
from ogar.db.models import QueryLedgerRow
from ogar.domain.models import Actor, Operation
from ogar.knowledge.models import MAX_EXPECTED, MAX_STATEMENT, Role, SubjectKind
from ogar.knowledge.service import KnowledgeError
from ogar.knowledge.subjects import SubjectError, normalise_subject
from ogar.llm.client import LLMError

EVAL_ACTOR = Actor(type="system", id="eval-harness")


class GoldenFact(BaseModel):
    """An analyst fact a case runs with. Inserted as ACTIVE before the case, revoked after it."""

    subject_kind: SubjectKind
    subject: str
    role: Role = Role.OTHER
    statement: str = Field(min_length=1, max_length=MAX_STATEMENT)
    expected_behaviour: str | None = Field(default=None, max_length=MAX_EXPECTED)

    @model_validator(mode="after")
    def _subject_parses(self) -> GoldenFact:
        try:
            normalise_subject(self.subject_kind, self.subject)
        except SubjectError as exc:
            raise ValueError(str(exc)) from exc
        return self


class GoldenHunt(BaseModel):
    id: str
    title: str
    input: str
    #: verdict that at least one hypothesis must reach
    expect_verdict: Literal["supported", "refuted", "inconclusive"]
    #: every one of these strings must appear in some finding (title, description, entities)
    expect_entities: list[str] = Field(default_factory=list)
    expect_gap: bool = False
    #: verdicts that must not appear on any hypothesis
    forbid_verdicts: list[str] = Field(default_factory=list)
    #: free-form labels for filtering (`positive`, `negative`, `gap`)
    tags: list[str] = Field(default_factory=list)
    #: every one of these `Gap.missing` values must be present among the mission's gaps
    expect_gap_kinds: list[str] = Field(default_factory=list)
    #: environment knowledge present while this case runs (and only then); see ``run_golden``
    facts: list[GoldenFact] = Field(default_factory=list)


class HuntScore(BaseModel):
    id: str
    passed: bool
    verdict_ok: bool
    recall: float
    gap_ok: bool
    verdicts: list[str]
    #: sorted unique ATT&CK ids taken from the mission's findings (empty when none were labelled)
    techniques: list[str] = Field(default_factory=list)
    findings: int
    queries: int
    queries_rejected: int
    rejected_ratio: float
    prompt_tokens: int
    completion_tokens: int
    #: prompt tokens served from the prefix cache (subset of prompt_tokens)
    cached_tokens: int = 0
    invalid_tool_calls: int
    planner_wakes: int
    seconds: float
    forced_close: bool
    mission_id: str
    error: str | None = None
    #: why the run failed (empty when it passed)
    reasons: list[str] = Field(default_factory=list)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def new_tokens(self) -> int:
        """Tokens actually computed: uncached prompt + completion."""
        return self.prompt_tokens - self.cached_tokens + self.completion_tokens


class HuntAggregate(BaseModel):
    id: str
    runs: int
    pass_rate: float
    verdict_ok_rate: float
    mean_recall: float
    mean_tokens: float
    min_tokens: int
    max_tokens: int
    #: derived: mean of (prompt - cached + completion); 0 in baselines saved before caching was tracked
    mean_new_tokens: float = 0.0
    mean_queries: float
    mean_rejected_ratio: float
    mean_seconds: float
    forced_close: int
    errors: int
    #: verdict signature (sorted hypothesis statuses, joined by ``+``; ``none`` when a run had
    #: no hypothesis) -> how many runs produced it. Missing on baselines saved before the spread.
    verdict_spread: dict[str, int] = Field(default_factory=dict)
    #: technique id -> how many runs had it on at least one finding
    technique_spread: dict[str, int] = Field(default_factory=dict)
    findings_min: int = 0
    findings_max: int = 0


class Baseline(BaseModel):
    model: str
    created_at: str
    repeat: int
    hunts: dict[str, HuntAggregate]


class Regression(BaseModel):
    hunt: str
    kind: Literal["pass_rate", "tokens", "missing"]
    detail: str

    @property
    def is_warning(self) -> bool:
        """Token growth is reported as a warning; it still fails the eval run."""
        return self.kind == "tokens"


def load_golden(path: Path) -> list[GoldenHunt]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    return [GoldenHunt.model_validate(item) for item in data["hunts"]]


def judge(
    hunt: GoldenHunt,
    *,
    verdicts: list[str],
    haystack: str,
    gap_kinds: list[str],
    error: str | None,
) -> tuple[bool, float, bool, list[str]]:
    """Pure scoring: (verdict_ok, recall, gap_ok, reasons). `haystack` must be lower-case."""
    reasons: list[str] = []
    missing = [e for e in hunt.expect_entities if e.lower() not in haystack]
    recall = 1.0 - len(missing) / len(hunt.expect_entities) if hunt.expect_entities else 1.0
    if missing:
        reasons.append(f"missing entities: {', '.join(missing)}")
    forbidden = sorted(set(verdicts) & set(hunt.forbid_verdicts))
    if forbidden:
        reasons.append(f"forbidden verdict present: {', '.join(forbidden)}")
    verdict_present = hunt.expect_verdict in verdicts
    if not verdict_present:
        reasons.append(
            f"verdict mismatch: expected {hunt.expect_verdict}, got {', '.join(verdicts) or 'none'}"
        )
    verdict_ok = verdict_present and not forbidden
    gap_ok = True
    if hunt.expect_gap and not gap_kinds:
        gap_ok = False
        reasons.append("missing gap: expected at least one gap")
    absent = [k for k in hunt.expect_gap_kinds if k not in gap_kinds]
    if absent:
        gap_ok = False
        reasons.append(
            f"missing gap kind: {', '.join(absent)} (got {', '.join(gap_kinds) or 'none'})"
        )
    if error is not None:
        reasons.append(f"error: {error}")
    return verdict_ok, recall, gap_ok, reasons


def verdict_signature(verdicts: list[str]) -> str:
    """One run's hypothesis statuses, order-independent.

    Duplicates stay, so two supported hypotheses are not the same signature as one. No hypothesis
    at all is ``none``.
    """
    return "+".join(sorted(verdicts)) if verdicts else "none"


def finding_techniques(props_list: list[dict[str, Any]]) -> list[str]:
    """Sorted unique technique ids recorded on findings. The program reads the graph; the model
    does not get to invent a second list for the report."""
    found: set[str] = set()
    for props in props_list:
        raw = props.get("technique_ids")
        if not isinstance(raw, list):
            continue
        for item in raw:
            if isinstance(item, str) and item.strip():
                found.add(item.strip().upper())
    return sorted(found)


def format_spread(counts: dict[str, int], runs: int) -> str:
    """``supported 4/5, inconclusive 1/5``. Empty when the hunt recorded nothing of that kind."""
    if not counts or runs <= 0:
        return "-"
    return ", ".join(f"{key} {count}/{runs}" for key, count in counts.items())


def select_hunts(
    hunts: list[GoldenHunt], only: list[str] | None = None, tags: list[str] | None = None
) -> list[GoldenHunt]:
    """Hunts matching `only` (ids) and, if given, carrying at least one of `tags`."""
    return [
        h for h in hunts if (not only or h.id in only) and (not tags or set(tags) & set(h.tags))
    ]


async def _revoke_quietly(deps: Deps, environment: str, refs: list[str]) -> None:
    for ref in refs:
        try:
            await deps.knowledge.revoke_fact(environment, ref, EVAL_ACTOR)
        except KnowledgeError:  # already revoked
            continue


async def run_golden(deps: Deps, operation: Operation, hunt: GoldenHunt) -> HuntScore:
    """Run one case. Facts are environment-level, so a case's ``facts`` must not outlive it:
    they are inserted as active facts of the eval harness before the case and revoked in a
    ``finally`` after it, and any active fact the harness left behind (a run killed between the
    two) is revoked first, so a case sees exactly its own facts and nobody else's harness facts.
    Cases run one after another; concurrent evals in one environment would see each other's."""
    environment = operation.environment
    stale = [
        f.ref for f in await deps.knowledge.list_facts(environment) if f.author == str(EVAL_ACTOR)
    ]
    await _revoke_quietly(deps, environment, stale)
    seeded: list[str] = []
    try:
        for fact in hunt.facts:
            view = await deps.knowledge.add_fact(
                environment,
                subject=fact.subject,
                kind=fact.subject_kind.value,
                role=fact.role.value,
                statement=fact.statement,
                expected=fact.expected_behaviour,
                actor=EVAL_ACTOR,
            )
            seeded.append(view.ref)
        return await _run_case(deps, operation, hunt)
    finally:
        await _revoke_quietly(deps, environment, seeded)


async def _run_case(deps: Deps, operation: Operation, hunt: GoldenHunt) -> HuntScore:
    started = time.monotonic()
    mission = await deps.hunt.create_mission(
        operation, title=f"[golden:{hunt.id}] {hunt.title}", input_text=hunt.input, actor=EVAL_ACTOR
    )
    error: str | None = None
    wakes = invalid = 0
    forced = False
    try:
        intake = await roles.run_intake(deps, operation, mission.id)
        run = await run_mission(deps, operation, mission.id)
        await build_report(deps, operation, mission.id)
        wakes, forced = run.planner_wakes, run.forced_close
        invalid = run.invalid_tool_calls + intake.invalid_tool_calls
        error = "; ".join(run.errors) or None
    except LLMError as exc:
        error = str(exc)
    snapshot = await deps.hunt.snapshot(mission.id)
    verdicts = [h.props["status"] for h in snapshot.of("hypothesis")]
    findings = snapshot.of("finding")
    haystack = " ".join(
        f"{f.props['title']} {f.props['description']} {' '.join(f.props['entities'])}"
        for f in findings
    ).lower()
    gap_kinds = [g.props["missing"] for g in snapshot.of("gap")]
    verdict_ok, recall, gap_ok, reasons = judge(
        hunt, verdicts=verdicts, haystack=haystack, gap_kinds=gap_kinds, error=error
    )
    async with deps.sessions() as session:
        ledger = (
            (
                await session.execute(
                    select(QueryLedgerRow).where(QueryLedgerRow.mission_id == mission.id)
                )
            )
            .scalars()
            .all()
        )
    rejected = sum(1 for r in ledger if r.status.startswith("rejected"))
    prompt_tokens, completion_tokens, cached_tokens = await mission_usage(deps, mission.id)
    return HuntScore(
        id=hunt.id,
        passed=verdict_ok and gap_ok and recall == 1.0 and error is None,
        verdict_ok=verdict_ok,
        recall=round(recall, 2),
        gap_ok=gap_ok,
        verdicts=verdicts,
        techniques=finding_techniques([f.props for f in findings]),
        findings=len(findings),
        queries=len(ledger),
        queries_rejected=rejected,
        rejected_ratio=round(rejected / len(ledger), 2) if ledger else 0.0,
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        cached_tokens=cached_tokens,
        invalid_tool_calls=invalid,
        planner_wakes=wakes,
        seconds=round(time.monotonic() - started, 1),
        forced_close=forced,
        mission_id=str(mission.id),
        error=error,
        reasons=reasons,
    )


def _mean(values: list[float]) -> float:
    return sum(values) / len(values) if values else 0.0


def _counts(keys: list[str]) -> dict[str, int]:
    found: dict[str, int] = {}
    for key in keys:
        found[key] = found.get(key, 0) + 1
    return found


def aggregate(scores: list[HuntScore]) -> list[HuntAggregate]:
    """Per-hunt statistics over repeated runs, in first-seen hunt order."""
    grouped: dict[str, list[HuntScore]] = {}
    for s in scores:
        grouped.setdefault(s.id, []).append(s)
    result = []
    for hunt_id, runs in grouped.items():
        tokens = [r.prompt_tokens + r.completion_tokens for r in runs]
        signatures = [verdict_signature(r.verdicts) for r in runs]
        techniques: dict[str, int] = {}
        for run in runs:
            for technique_id in dict.fromkeys(run.techniques):
                techniques[technique_id] = techniques.get(technique_id, 0) + 1
        finding_counts = [r.findings for r in runs]
        result.append(
            HuntAggregate(
                id=hunt_id,
                runs=len(runs),
                pass_rate=round(_mean([float(r.passed) for r in runs]), 3),
                verdict_ok_rate=round(_mean([float(r.verdict_ok) for r in runs]), 3),
                mean_recall=round(_mean([r.recall for r in runs]), 3),
                mean_tokens=round(_mean([float(t) for t in tokens]), 1),
                min_tokens=min(tokens),
                max_tokens=max(tokens),
                mean_new_tokens=round(_mean([float(r.new_tokens) for r in runs]), 1),
                mean_queries=round(_mean([float(r.queries) for r in runs]), 2),
                mean_rejected_ratio=round(_mean([r.rejected_ratio for r in runs]), 3),
                mean_seconds=round(_mean([r.seconds for r in runs]), 1),
                forced_close=sum(1 for r in runs if r.forced_close),
                errors=sum(1 for r in runs if r.error is not None),
                verdict_spread=dict(
                    sorted(_counts(signatures).items(), key=lambda kv: (-kv[1], kv[0]))
                ),
                technique_spread=dict(sorted(techniques.items())),
                findings_min=min(finding_counts),
                findings_max=max(finding_counts),
            )
        )
    return result


def compare(
    current: list[HuntAggregate],
    baseline: Baseline,
    *,
    token_tolerance: float = 0.25,
    pass_rate_tolerance: float = 0.0,
    check_missing: bool = False,
) -> list[Regression]:
    """Regressions of `current` against `baseline`.

    `check_missing` must be set only for an unfiltered run: a hunt present in the baseline but
    absent from a filtered run is not a regression.
    """
    by_id = {a.id: a for a in current}
    found: list[Regression] = []
    for hunt_id, base in baseline.hunts.items():
        cur = by_id.get(hunt_id)
        if cur is None:
            if check_missing:
                found.append(Regression(hunt=hunt_id, kind="missing", detail="not run"))
            continue
        if cur.pass_rate < base.pass_rate - pass_rate_tolerance:
            found.append(
                Regression(
                    hunt=hunt_id,
                    kind="pass_rate",
                    detail=f"pass rate {cur.pass_rate:.2f} < baseline {base.pass_rate:.2f}",
                )
            )
        if base.mean_tokens > 0 and cur.mean_tokens > base.mean_tokens * (1 + token_tolerance):
            found.append(
                Regression(
                    hunt=hunt_id,
                    kind="tokens",
                    detail=(
                        f"mean tokens {cur.mean_tokens:.0f} > baseline {base.mean_tokens:.0f} "
                        f"(+{cur.mean_tokens / base.mean_tokens - 1:.0%}, "
                        f"tolerance {token_tolerance:.0%})"
                    ),
                )
            )
    return found


def new_hunts(current: list[HuntAggregate], baseline: Baseline) -> list[str]:
    """Hunt ids in the run that the baseline does not know (reported, not regressions)."""
    return [a.id for a in current if a.id not in baseline.hunts]


def make_baseline(aggregates: list[HuntAggregate], model: str, repeat: int) -> Baseline:
    return Baseline(
        model=model,
        created_at=datetime.now(UTC).isoformat(),
        repeat=repeat,
        hunts={a.id: a for a in aggregates},
    )


def save_baseline(baseline: Baseline, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(baseline.model_dump_json(indent=2) + "\n", encoding="utf-8")


def load_baseline(path: Path) -> Baseline:
    return Baseline.model_validate_json(path.read_text(encoding="utf-8"))


def write_results(
    scores: list[HuntScore],
    out_dir: Path,
    model: str,
    aggregates: list[HuntAggregate] | None = None,
) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"golden-{datetime.now(UTC):%Y%m%dT%H%M%S}-{uuid.uuid4().hex[:6]}.json"
    path.write_text(
        json.dumps(
            {
                "model": model,
                "scores": [s.model_dump() for s in scores],
                "aggregates": [a.model_dump() for a in (aggregates or aggregate(scores))],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return path


def render_table(scores: list[HuntScore]) -> str:
    head = f"{'hunt':28} {'pass':5} {'verdicts':28} {'recall':6} {'q':>3} {'rej':>4} {'tokens':>9} {'new':>9} {'sec':>6}"
    lines = [head, "-" * len(head)]
    for s in scores:
        lines.append(
            f"{s.id:28} {'PASS' if s.passed else 'FAIL':5} {','.join(s.verdicts)[:28]:28} "
            f"{s.recall:<6} {s.queries:>3} {s.rejected_ratio:>4} "
            f"{s.prompt_tokens + s.completion_tokens:>9} {s.new_tokens:>9} {s.seconds:>6}"
        )
    return "\n".join(lines)


def render_failures(scores: list[HuntScore]) -> str:
    """One block per failed run with the reasons; empty when everything passed."""
    lines = []
    for s in scores:
        if s.passed:
            continue
        lines.append(f"FAIL {s.id} (mission {s.mission_id})")
        lines.extend(f"    - {r}" for r in s.reasons or ["unknown"])
    return "\n".join(lines)


def render_aggregate(aggregates: list[HuntAggregate]) -> str:
    head = (
        f"{'hunt':28} {'runs':>4} {'pass':>5} {'verd':>5} {'recall':>6} "
        f"{'tok mean':>9} {'min':>8} {'max':>8} {'q':>5} {'rej':>5} {'sec':>6} {'forced':>6} {'err':>3}"
    )
    lines = [head, "-" * len(head)]
    for a in aggregates:
        lines.append(
            f"{a.id:28} {a.runs:>4} {a.pass_rate:>5.2f} {a.verdict_ok_rate:>5.2f} "
            f"{a.mean_recall:>6.2f} {a.mean_tokens:>9.0f} {a.min_tokens:>8} {a.max_tokens:>8} "
            f"{a.mean_queries:>5.1f} {a.mean_rejected_ratio:>5.2f} {a.mean_seconds:>6.1f} "
            f"{a.forced_close:>6} {a.errors:>3}"
        )
    return "\n".join(lines)


def render_spread(aggregates: list[HuntAggregate]) -> str:
    """One row per hunt: how verdicts, techniques, finding counts and tokens varied across runs.

    This is a report. It does not decide whether the run passed.
    """
    header = ["hunt", "verdicts", "techniques", "findings", "tokens"]
    rows = [
        [
            agg.id,
            format_spread(agg.verdict_spread, agg.runs),
            format_spread(agg.technique_spread, agg.runs),
            f"{agg.findings_min}-{agg.findings_max}",
            f"{agg.min_tokens}-{agg.max_tokens}",
        ]
        for agg in aggregates
    ]
    widths = [len(cell) for cell in header]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(cell))

    def line(cells: list[str]) -> str:
        return "  ".join(cell.ljust(widths[index]) for index, cell in enumerate(cells))

    lines = ["spread (value count / runs; findings and tokens are min-max)", line(header)]
    lines.append("  ".join("-" * width for width in widths))
    lines.extend(line(row) for row in rows)
    return "\n".join(lines)


def render_comparison(
    current: list[HuntAggregate], baseline: Baseline, regressions: list[Regression]
) -> str:
    bad = {r.hunt for r in regressions}
    head = f"{'hunt':28} {'pass now/base':>14} {'tokens now/base':>20} {'status':8}"
    lines = [f"baseline: {baseline.model}, {baseline.created_at}, repeat={baseline.repeat}", head]
    lines.append("-" * len(head))
    for a in current:
        base = baseline.hunts.get(a.id)
        if base is None:
            lines.append(f"{a.id:28} {'-':>14} {'-':>20} {'new':8}")
            continue
        lines.append(
            f"{a.id:28} {f'{a.pass_rate:.2f}/{base.pass_rate:.2f}':>14} "
            f"{f'{a.mean_tokens:.0f}/{base.mean_tokens:.0f}':>20} "
            f"{'REGRESS' if a.id in bad else 'ok':8}"
        )
    for r in regressions:
        lines.append(f"{'WARNING' if r.is_warning else 'REGRESSION'} {r.hunt}: {r.detail}")
    return "\n".join(lines)
