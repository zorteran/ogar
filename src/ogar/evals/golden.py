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
from typing import Literal

import yaml
from pydantic import BaseModel, Field
from sqlalchemy import select

from ogar.agents import roles
from ogar.agents.deps import Deps
from ogar.agents.engine import run_mission
from ogar.agents.reporter import build_report, mission_tokens
from ogar.db.models import QueryLedgerRow
from ogar.domain.models import Actor, Operation
from ogar.llm.client import LLMError

EVAL_ACTOR = Actor(type="system", id="eval-harness")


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


class HuntScore(BaseModel):
    id: str
    passed: bool
    verdict_ok: bool
    recall: float
    gap_ok: bool
    verdicts: list[str]
    findings: int
    queries: int
    queries_rejected: int
    rejected_ratio: float
    prompt_tokens: int
    completion_tokens: int
    invalid_tool_calls: int
    planner_wakes: int
    seconds: float
    forced_close: bool
    mission_id: str
    error: str | None = None


def load_golden(path: Path) -> list[GoldenHunt]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    return [GoldenHunt.model_validate(item) for item in data["hunts"]]


async def run_golden(deps: Deps, operation: Operation, hunt: GoldenHunt) -> HuntScore:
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
    hits = [e for e in hunt.expect_entities if e.lower() in haystack]
    recall = len(hits) / len(hunt.expect_entities) if hunt.expect_entities else 1.0
    verdict_ok = hunt.expect_verdict in verdicts and not set(verdicts) & set(hunt.forbid_verdicts)
    gap_ok = bool(snapshot.of("gap")) or not hunt.expect_gap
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
    prompt_tokens, completion_tokens = await mission_tokens(deps, mission.id)
    return HuntScore(
        id=hunt.id,
        passed=verdict_ok and gap_ok and recall == 1.0 and error is None,
        verdict_ok=verdict_ok,
        recall=round(recall, 2),
        gap_ok=gap_ok,
        verdicts=verdicts,
        findings=len(findings),
        queries=len(ledger),
        queries_rejected=rejected,
        rejected_ratio=round(rejected / len(ledger), 2) if ledger else 0.0,
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        invalid_tool_calls=invalid,
        planner_wakes=wakes,
        seconds=round(time.monotonic() - started, 1),
        forced_close=forced,
        mission_id=str(mission.id),
        error=error,
    )


def write_results(scores: list[HuntScore], out_dir: Path, model: str) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"golden-{datetime.now(UTC):%Y%m%dT%H%M%S}-{uuid.uuid4().hex[:6]}.json"
    path.write_text(
        json.dumps({"model": model, "scores": [s.model_dump() for s in scores]}, indent=2),
        encoding="utf-8",
    )
    return path


def render_table(scores: list[HuntScore]) -> str:
    head = f"{'hunt':24} {'pass':5} {'verdicts':28} {'recall':6} {'q':>3} {'rej':>4} {'tokens':>9} {'sec':>6}"
    lines = [head, "-" * len(head)]
    for s in scores:
        lines.append(
            f"{s.id:24} {'PASS' if s.passed else 'FAIL':5} {','.join(s.verdicts)[:28]:28} "
            f"{s.recall:<6} {s.queries:>3} {s.rejected_ratio:>4} "
            f"{s.prompt_tokens + s.completion_tokens:>9} {s.seconds:>6}"
        )
    return "\n".join(lines)
