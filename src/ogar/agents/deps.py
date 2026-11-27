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
from ogar.hunt.service import EnvOverview, HuntService
from ogar.knowledge.reviews import ReviewService
from ogar.knowledge.service import KnowledgeService
from ogar.llm.client import LLMClient
from ogar.services.network import NetworkService
from ogar.services.query import QueryService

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

    def __post_init__(self) -> None:
        if self.knowledge is None:
            self.knowledge = KnowledgeService(self.sessions, self.settings.classification.default)
        if self.reviews is None:
            self.reviews = ReviewService(
                self.sessions, self.knowledge, self.settings.classification.default
            )

    async def env_overview(self, operation: Operation) -> EnvOverview:
        """The environment graph as the prompts see it, with the SOURCES line when the
        operation spans several sources."""
        overview = await self.hunt.env_overview(operation)
        infos = await self.query.source_infos(operation)
        if len(infos) > 1:
            overview.source_infos = infos
        return overview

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
                        duration_ms=step.duration_ms,
                    )
                )

        return record
