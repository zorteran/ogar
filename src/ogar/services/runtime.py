"""Composition root: build the object graph from settings. CLI, API and engine all use this."""

from __future__ import annotations

import contextlib
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from sqlalchemy.exc import SQLAlchemyError

from ogar.actuator import arkime as arkime_actions
from ogar.actuator import detections as detection_actions
from ogar.actuator.service import Actuator
from ogar.agents.deps import Deps
from ogar.backends.registry import create_network_backends, create_siem_backend
from ogar.config import ResolvedEnvironment, Settings
from ogar.db.session import SessionFactory, make_engine, make_session_factory
from ogar.emulation import service as emulation
from ogar.evidence.store import FilesystemEvidenceStore
from ogar.hunt.events import EventBus
from ogar.hunt.service import HuntService
from ogar.knowledge.service import KnowledgeService
from ogar.llm.client import LLMClient, OpenAIChatClient
from ogar.services import sources
from ogar.services.network import NetworkService
from ogar.services.query import QueryService

log = logging.getLogger("ogar.runtime")


def _connections(
    settings: Settings,
) -> tuple[dict[str, ResolvedEnvironment], dict[str, Any], dict[tuple[str, str | None], Any]]:
    """Environments, SIEM backends and network backends for the sources the settings name."""
    # default environment first: source-less calls without an operation use its primary
    names = settings.environment_names()
    env_names = [settings.environment] if settings.environment in names else []
    env_names += [n for n in names if n != settings.environment]
    environments = {n: settings.environment_def(n) for n in env_names}
    used = list(dict.fromkeys(src for env in environments.values() for src in env.sources))
    backends = {name: create_siem_backend(settings.source(name)) for name in used}
    #: (source, cluster) -> network backend; cluster None = the source's local data
    networks = {
        (name, cluster): nb
        for name in used
        for cluster, nb in create_network_backends(settings.source(name)).items()
    }
    return environments, backends, networks


async def _stored_sources(sessions: SessionFactory, settings: Settings) -> list[str]:
    """Lay the sources defined in the UI over the settings (ADR-020). A database that does not
    have the table yet (before `ogar db upgrade`) simply has none."""
    try:
        async with sessions() as session:
            rows = await sources.list_rows(session)
    except SQLAlchemyError:
        return []
    return sources.apply_overlay(settings, rows)


async def reload_sources(deps: Deps) -> list[str]:
    """Rebuild the connections after a source was added or changed, without a restart.
    Queries already in flight finish on the old connection; it is closed afterwards."""
    notes = await _stored_sources(deps.sessions, deps.settings)
    environments, backends, networks = _connections(deps.settings)
    old = deps.query.replace_backends(backends, environments)
    old_net = deps.net
    store = deps.query.store
    deps.net = NetworkService(deps.sessions, networks, store, environments) if networks else None
    for backend in old:
        with contextlib.suppress(Exception):
            await backend.aclose()
    if old_net is not None:
        with contextlib.suppress(Exception):
            await old_net.aclose()
    return notes


@asynccontextmanager
async def runtime(settings: Settings, llm: LLMClient | None = None) -> AsyncIterator[Deps]:
    engine = make_engine(settings.database.url)
    sessions = make_session_factory(engine)
    for note in await _stored_sources(sessions, settings):
        log.warning("%s", note)
    environments, backends, networks = _connections(settings)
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
    deps = Deps(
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
    try:
        yield deps
    finally:
        if own_llm is not None:
            await own_llm.aclose()
        # whatever is connected NOW: sources may have been reloaded since the start
        for backend in deps.query.backends():
            with contextlib.suppress(Exception):
                await backend.aclose()
        if deps.net is not None:
            with contextlib.suppress(Exception):
                await deps.net.aclose()
        await engine.dispose()
