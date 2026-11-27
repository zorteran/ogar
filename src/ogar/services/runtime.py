"""Composition root: build the object graph from settings. CLI, API and engine all use this."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from ogar.actuator import arkime as arkime_actions
from ogar.actuator import detections as detection_actions
from ogar.actuator.service import Actuator
from ogar.agents.deps import Deps
from ogar.backends.registry import create_network_backends, create_siem_backend
from ogar.config import Settings
from ogar.db.session import make_engine, make_session_factory
from ogar.emulation import service as emulation
from ogar.evidence.store import FilesystemEvidenceStore
from ogar.hunt.events import EventBus
from ogar.hunt.service import HuntService
from ogar.knowledge.service import KnowledgeService
from ogar.llm.client import LLMClient, OpenAIChatClient
from ogar.services.network import NetworkService
from ogar.services.query import QueryService


@asynccontextmanager
async def runtime(settings: Settings, llm: LLMClient | None = None) -> AsyncIterator[Deps]:
    engine = make_engine(settings.database.url)
    sessions = make_session_factory(engine)
    # default environment first: source-less calls without an operation use its primary
    env_names = [
        settings.environment,
        *(n for n in settings.environment_names() if n != settings.environment),
    ]
    environments = {n: settings.environment_def(n) for n in env_names}
    used = list(dict.fromkeys(src for env in environments.values() for src in env.sources))
    backends = {name: create_siem_backend(settings.source(name)) for name in used}
    #: (source, cluster) -> network backend; cluster None = the source's local data
    networks = {
        (name, cluster): nb
        for name in used
        for cluster, nb in create_network_backends(settings.source(name)).items()
    }
    own_llm = OpenAIChatClient(settings.llm) if llm is None else None
    store = FilesystemEvidenceStore(settings.evidence.root)
    actuator = Actuator(sessions, settings)
    actuator.register(arkime_actions.TAG_SESSIONS, arkime_actions.tag_sessions)
    actuator.register(arkime_actions.PACKET_HUNT, arkime_actions.packet_hunt)
    actuator.register(detection_actions.REPO_COMMIT, detection_actions.repo_commit)
    actuator.register(detection_actions.GITLAB_MR, detection_actions.gitlab_merge_request)
    actuator.register(detection_actions.GITLAB_ISSUE, detection_actions.gitlab_issue)
    actuator.register(detection_actions.KIBANA_RULE, detection_actions.kibana_rule_create)
    actuator.register(emulation.EMULATION_RUN, emulation.execute)
    try:
        yield Deps(
            settings=settings,
            sessions=sessions,
            llm=llm or own_llm,  # type: ignore[arg-type]
            hunt=HuntService(sessions, EventBus()),
            query=QueryService(
                sessions, backends, store, settings.environment, environments=environments
            ),
            net=NetworkService(sessions, networks, store, environments) if networks else None,
            actuator=actuator,
            knowledge=KnowledgeService(sessions, settings.classification.default),
        )
    finally:
        if own_llm is not None:
            await own_llm.aclose()
        for backend in backends.values():
            await backend.aclose()
        for network in networks.values():
            await network.aclose()
        await engine.dispose()
