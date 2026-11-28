"""What agents need to do their job, bundled once."""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from ogar.actuator.service import Actuator
from ogar.agents.loop import Step
from ogar.config import Settings
from ogar.db.models import AgentStepRow
from ogar.db.session import SessionFactory
from ogar.domain.models import Operation
from ogar.guard.scope import cluster_in_scope
from ogar.hunt.gate import MissionGate
from ogar.hunt.service import EnvOverview, HuntService
from ogar.knowledge.reviews import ReviewService
from ogar.knowledge.service import KnowledgeService
from ogar.llm.client import LLMClient
from ogar.services.events import EventService
from ogar.services.network import NetworkService
from ogar.services.query import QueryService, SourceError

_PCAP_CAP = 12
LANGUAGE_NAMES = {"pl": "Polish", "en": "English"}


@dataclass
class Deps:
    settings: Settings
    sessions: SessionFactory
    llm: LLMClient
    hunt: HuntService
    query: QueryService
    net: NetworkService | None = None
    actuator: Actuator | None = None
    #: environment knowledge (assets, analyst facts); built from ``sessions`` when not given
    knowledge: KnowledgeService = field(default=None)  # type: ignore[assignment]
    #: analyst reviews of findings (ADR-016); built from ``knowledge`` when not given
    reviews: ReviewService = field(default=None)  # type: ignore[assignment]
    #: test hook for the embeddings endpoint
    embedding_transport: Any = None
    #: how many missions this process drives at once (``engine.max_concurrent_missions``); one
    #: per Deps, never shared between Deps. Chat is not gated by it.
    mission_gate: MissionGate = field(default=None)  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.mission_gate is None:
            self.mission_gate = MissionGate(self.settings.engine.max_concurrent_missions)
        if self.knowledge is None:
            self.knowledge = KnowledgeService(self.sessions, self.settings.classification.default)
        if self.reviews is None:
            self.reviews = ReviewService(
                self.sessions, self.knowledge, self.settings.classification.default
            )
        # observations read the results they cite (evidence store) and name the hosts that own
        # the addresses in them (asset inventory)
        self.hunt.attach_evidence(self.query.store, self.knowledge.hosts_in_text)

    @property
    def events(self) -> EventService:
        """Structured event queries on the path that works for their targets (ADR-015).
        Stateless, so built from the current parts on every access."""
        return EventService(self.query, self.settings, self.hunt.esql_blocked_aliases)

    async def env_overview(self, operation: Operation) -> EnvOverview:
        """The environment graph as the prompts see it, with the SOURCES line when the
        operation spans several sources."""
        overview = await self.hunt.env_overview(operation)
        infos = await self.query.source_infos(operation)
        if len(infos) > 1:
            overview.source_infos = infos
        overview.pcap_line = await self.pcap_line(operation)
        return overview

    async def pcap_line(self, operation: Operation) -> str | None:
        """Which clusters have their own Arkime (PCAP); only when sensor Arkimes exist, so
        single-Arkime deployments keep their prompts unchanged."""
        if self.net is None:
            return None
        try:
            sources = self.query.sources_for(operation)
        except SourceError:
            return None
        primary = self.query.primary_of(operation)
        multi = len(sources) > 1
        have: list[str] = []
        lacking: list[str] = []
        sensors_exist = False
        for src in sources:
            prefix = f"{src}/" if multi and src != primary else ""
            sensors = self.net.clusters_with_network(operation, src)
            sensors_exist = sensors_exist or bool(sensors)
            if src in self.net.sources_with_network(operation):
                have.append(f"{prefix}(local)")
            have += [prefix + c for c in sensors]
            aliases = await self.hunt.remote_cluster_aliases(
                operation, None if src == primary else src
            )
            patterns = operation.scope.patterns_for(src, primary)
            lacking += [
                prefix + a for a in aliases if a not in sensors and cluster_in_scope(a, patterns)
            ]
        if not sensors_exist:
            return None

        def cap(names: list[str]) -> str:
            names = sorted(names)
            more = f" +{len(names) - _PCAP_CAP} more" if len(names) > _PCAP_CAP else ""
            return ", ".join(names[:_PCAP_CAP]) + more

        line = f"PCAP (Arkime): {cap(have)}"
        if lacking:
            line += f"; none for: {cap(lacking)}"
        return line

    def language_directive(self) -> str:
        """Appended by code to every system prompt (internal prompts stay English)."""
        name = LANGUAGE_NAMES[self.settings.language]
        return (
            f"\n\nOUTPUT LANGUAGE: every text meant for humans (statements, descriptions, "
            f"titles, reasons, summaries, reports) MUST be written in {name}. Field names, "
            "query text, identifiers and technique IDs stay as they are."
        )

    def recorder(
        self,
        *,
        role: str,
        mission_id: uuid.UUID | None,
        operation_id: uuid.UUID | None,
        intent_id: uuid.UUID | None = None,
    ) -> Callable[[Step], Awaitable[None]]:
        run_id = uuid.uuid4()

        async def record(step: Step) -> None:
            async with self.sessions() as session, session.begin():
                session.add(
                    AgentStepRow(
                        mission_id=mission_id,
                        operation_id=operation_id,
                        intent_id=intent_id,
                        role=role,
                        run_id=run_id,
                        kind=step.kind,
                        tool_name=step.tool_name,
                        tool_args=step.tool_args,
                        text=step.text[:8000],
                        ok=step.ok,
                        prompt_tokens=step.prompt_tokens,
                        completion_tokens=step.completion_tokens,
                        cached_tokens=step.cached_tokens,
                        duration_ms=step.duration_ms,
                    )
                )

        return record
