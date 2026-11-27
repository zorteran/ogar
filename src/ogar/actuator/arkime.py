"""Arkime actions: tag the sessions a mission points at, start a packet hunt."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from ogar.backends.registry import create_arkime_writer
from ogar.config import Settings
from ogar.domain.models import Operation, TimeRange


def _primary(settings: Settings, operation: Operation) -> str | None:
    try:
        return settings.primary_source(operation.environment)
    except KeyError:
        return None


TAG_SESSIONS = "arkime.tag_sessions"
PACKET_HUNT = "arkime.hunt"


async def tag_sessions(
    settings: Settings, operation: Operation, params: dict[str, Any]
) -> dict[str, Any]:
    cluster = params.get("cluster")  # sessions found in a sensor's Arkime are tagged there
    writer = create_arkime_writer(
        settings, _primary(settings, operation), str(cluster) if cluster else None
    )
    try:
        result: dict[str, Any] = await writer.add_tags(
            list(params["session_ids"]), list(params["tags"])
        )
        return result
    finally:
        await writer.aclose()


async def packet_hunt(
    settings: Settings, operation: Operation, params: dict[str, Any]
) -> dict[str, Any]:
    window = TimeRange(
        start=max(datetime.fromisoformat(params["time_from"]), operation.scope.time_from),
        end=min(datetime.fromisoformat(params["time_to"]), operation.scope.time_to),
    )
    cluster = params.get("cluster")  # set when the hunt was requested on a sensor's Arkime
    writer = create_arkime_writer(
        settings, _primary(settings, operation), str(cluster) if cluster else None
    )
    try:
        result: dict[str, Any] = await writer.create_hunt(
            name=str(params["name"]),
            expression=str(params["expression"]),
            search=str(params["search"]),
            time_range=window,
            total=int(params.get("total", 1000)),
        )
        return result
    finally:
        await writer.aclose()
