"""Fact proposals at mission close (ADR-016).

Code picks the candidates: entities that appear in the observations of at least one refuted
hypothesis, in no finding of the mission, that parse as a subject and have no fact yet. For each
one the reporter's model is asked, once, for a role and a statement based only on those
observation summaries (never raw rows). The result is stored as a ``proposed`` fact: inert until
a human accepts it, so an agent cannot explain away its own mission.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field

from pydantic import BaseModel, Field

from ogar.agents import prompts
from ogar.agents.deps import Deps
from ogar.agents.loop import Tool, run_agent
from ogar.audit import log as audit
from ogar.db.models import GraphNodeRow
from ogar.domain.models import Actor, Operation
from ogar.graphs.kinds import normalise_host
from ogar.hunt.service import Snapshot
from ogar.knowledge.models import (
    MAX_EXPECTED,
    MAX_STATEMENT,
    FactView,
    Role,
    SubjectKind,
)
from ogar.knowledge.subjects import extract_entities, meaningless_address, parse_ip

log = logging.getLogger("ogar.agents.fact_proposals")

PROPOSER = Actor(type="agent", id="reporter")
MAX_PROPOSALS = 5
MAX_TEXTS = 6
MAX_TEXT_CHARS = 400


@dataclass
class Candidate:
    kind: SubjectKind
    subject: str
    #: observation ids that mention it (their number orders the candidates)
    observation_ids: set[str] = field(default_factory=set)
    texts: list[str] = field(default_factory=list)


def _key(entity: str) -> tuple[SubjectKind, str] | None:
    text = entity.strip()
    if not text:
        return None
    if ip := parse_ip(text):
        return SubjectKind.IP, ip
    if "\\" in text or "@" in text:
        return SubjectKind.ACCOUNT, text.lower()
    if any(c.isspace() for c in text):
        return None
    return SubjectKind.HOST, normalise_host(text)


def select_candidates(
    snapshot: Snapshot,
    *,
    covered: set[tuple[str, str]],
    known_hosts: set[str],
    known_accounts: set[str],
    limit: int = MAX_PROPOSALS,
) -> list[Candidate]:
    """Deterministic candidate choice, most frequent entity first, at most ``limit``."""
    refuted = {str(h.id) for h in snapshot.of("hypothesis") if h.props["status"] == "refuted"}
    refuted_intents = {
        str(i.id) for i in snapshot.of("intent") if i.props.get("hypothesis_id") in refuted
    }
    cited: set[tuple[SubjectKind, str]] = set()
    for finding in snapshot.of("finding"):
        for entity in finding.props.get("entities", []):
            if (found := _key(str(entity))) is not None:
                cited.add(found)
    found_by_key: dict[tuple[SubjectKind, str], Candidate] = {}
    observations: list[GraphNodeRow] = [
        o for o in snapshot.of("observation") if o.props["intent_id"] in refuted_intents
    ]
    for obs in observations:
        text = str(obs.props["text"])
        for entity in extract_entities(text, known_hosts, known_accounts):
            key = _key(entity)
            if key is None or key in cited or (key[0].value, key[1]) in covered:
                continue
            cand = found_by_key.setdefault(key, Candidate(kind=key[0], subject=key[1]))
            if str(obs.id) not in cand.observation_ids:
                cand.observation_ids.add(str(obs.id))
                cand.texts.append(" ".join(text.split())[:MAX_TEXT_CHARS])
    ranked = sorted(found_by_key.values(), key=lambda c: (-len(c.observation_ids), c.subject))
    return ranked[:limit]


class ProposeArgs(BaseModel):
    role: Role
    statement: str = Field(min_length=1, max_length=MAX_STATEMENT)
    expected_behaviour: str | None = Field(default=None, max_length=MAX_EXPECTED)


class SkipArgs(BaseModel):
    reason: str = Field(default="", max_length=200)


async def _ask(
    deps: Deps, operation: Operation, mission_id: uuid.UUID, cand: Candidate
) -> ProposeArgs | None:
    """One LLM call about one candidate; ``ProposeArgs`` or None for skip / no answer."""
    answer: list[ProposeArgs] = []

    async def propose(args: ProposeArgs) -> str:
        answer.append(args)
        return "recorded"

    async def skip(args: SkipArgs) -> str:
        return "skipped"

    user = (
        f"ENTITY ({cand.kind.value}): {cand.subject}\n"
        f"ALLOWED ROLES: {', '.join(r.value for r in Role)}\n\n"
        "OBSERVATIONS (summaries from the hunt):\n"
        + "\n".join(f"- {t}" for t in cand.texts[:MAX_TEXTS])
    )
    await run_agent(
        deps.llm,
        model=deps.settings.llm.model_for("reporter"),
        llm_params=deps.settings.llm.params_for("reporter"),
        system=prompts.load("fact_proposal") + deps.language_directive(),
        user=user,
        tools=[
            Tool("propose_fact", "Propose a fact about the entity.", ProposeArgs, propose, True),
            Tool("skip", "The role is not clear from the observations.", SkipArgs, skip, True),
        ],
        max_steps=4,
        context_budget=deps.settings.llm.context_budget,
        recorder=deps.recorder(role="reporter", mission_id=mission_id, operation_id=operation.id),
    )
    return answer[0] if answer else None


async def _audit_error(
    deps: Deps, operation: Operation, mission_id: uuid.UUID, detail: str
) -> None:
    try:
        async with deps.sessions() as session, session.begin():
            audit.record(
                session,
                actor=PROPOSER,
                action="fact.propose",
                outcome="error",
                object_ref=f"mission:{mission_id}",
                operation_id=operation.id,
                detail={"environment": operation.environment, "error": detail[:500]},
            )
    except Exception:
        log.warning("could not audit a failed fact proposal", exc_info=True)


async def propose_facts_for_mission(
    deps: Deps, operation: Operation, mission_id: uuid.UUID
) -> list[FactView]:
    """Propose facts for the entities of a closed mission. Never raises: a failure is logged and
    audited, the mission stays closed and its report is unaffected."""
    if not deps.settings.knowledge.propose_facts:
        return []
    created: list[FactView] = []
    try:
        snapshot = await deps.hunt.snapshot(mission_id)
        if snapshot.mission.status != "closed":
            return []
        assets = await deps.knowledge.list_assets(operation.environment, limit=5000)
        known_hosts = {
            normalise_host(n)
            for a in assets
            if a.kind == "host"
            for n in (a.key, *a.names)
            if str(n).strip()
        }
        known_accounts = {a.key.lower() for a in assets if a.kind == "account"}
        candidates = select_candidates(
            snapshot,
            covered=await deps.knowledge.covered_subjects(operation.environment),
            known_hosts=known_hosts,
            known_accounts=known_accounts,
        )
    except Exception as exc:
        log.warning("fact proposals: candidate selection failed", exc_info=True)
        await _audit_error(deps, operation, mission_id, f"candidate selection: {exc}")
        return created
    for cand in candidates:
        if meaningless_address(cand.subject):
            continue  # the knowledge service would refuse it; do not spend a model call
        try:
            answer = await _ask(deps, operation, mission_id, cand)
            if answer is None:
                continue
            created.append(
                await deps.knowledge.propose_fact(
                    operation.environment,
                    subject=cand.subject,
                    kind=cand.kind.value,
                    role=answer.role.value,
                    statement=answer.statement,
                    expected=answer.expected_behaviour,
                    actor=PROPOSER,
                    source_ref=f"mission:{mission_id}",
                )
            )
        except Exception as exc:
            log.warning("fact proposal for %s failed", cand.subject, exc_info=True)
            await _audit_error(deps, operation, mission_id, f"{cand.subject}: {exc}")
    return created
