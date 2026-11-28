"""IOC hits per environment.

Indicators and CTI reports are instance-wide (threat graph), but a sighting is a fact about one
environment's data: the hits of a sweep in environment A say nothing about environment B. A sweep
therefore writes ``Ioc.by_environment[<environment>]``; this module reads it back for an
operation's environment, and attributes the hits of rows written before that existed (they hold
one global count) to the environment of the sweep mission that recorded the lead for them.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ogar.db.models import GraphNodeRow, MissionRow, OperationRow
from ogar.graphs.kinds import Ioc, IocEnvSightings

#: lead text written by ``ogar.cti.sweep``: ``IOC <type> <value> seen <n>x in <where>...``
_LEAD = re.compile(r"^IOC (?P<type>\S+) (?P<value>.+?) seen \d+x in ")


def ioc_key(ioc_type: str, value: str) -> str:
    return f"{ioc_type}:{value.lower()}"


async def legacy_attribution(session: AsyncSession) -> dict[str, tuple[str, datetime]]:
    """Indicator key -> (environment, time) of the latest sweep mission that recorded a lead
    for it. A sweep mission belongs to one operation, so to one environment. Indicators no
    sweep mission mentions are absent: their old hits cannot be attributed."""
    rows = (
        await session.execute(
            select(GraphNodeRow.props, MissionRow.created_at, OperationRow.environment)
            .join(MissionRow, GraphNodeRow.mission_id == MissionRow.id)
            .join(OperationRow, MissionRow.operation_id == OperationRow.id)
            .where(GraphNodeRow.kind == "lead", MissionRow.input_kind == "ioc_sweep")
        )
    ).all()
    out: dict[str, tuple[str, datetime]] = {}
    for props, at, environment in rows:
        match = _LEAD.match(str(props.get("text", "")))
        if match is None:
            continue
        key = ioc_key(match["type"], match["value"])
        if key not in out or at > out[key][1]:
            out[key] = (environment, at)
    return out


def attribute_legacy(
    ioc: Ioc, key: str, attribution: dict[str, tuple[str, datetime]]
) -> dict[str, IocEnvSightings]:
    """``by_environment`` entries a row without any can be given from its global fields: its
    old count belongs to the environment of the sweep that hit it, if one is known."""
    where = attribution.get(key)
    if ioc.by_environment or ioc.sightings <= 0 or where is None:
        return {}
    environment, at = where
    return {
        environment: IocEnvSightings(
            sightings=ioc.sightings,
            sightings_by_instance=dict(ioc.sightings_by_instance),
            last_sighting=ioc.last_sighting,
            last_swept_at=at.isoformat(),
        )
    }


def environment_props(
    props: dict[str, Any],
    environment: str,
    attribution: dict[str, tuple[str, datetime]] | None = None,
) -> dict[str, Any]:
    """The props of an indicator as one environment sees them: ``sightings``,
    ``sightings_by_instance`` and ``last_sighting`` are that environment's (0 / {} / null when it
    was never swept for the indicator, or when old hits cannot be attributed to it) and
    ``last_swept_at`` says when it was last swept there (null = never)."""
    ioc = Ioc.model_validate(props)
    key = ioc_key(ioc.ioc_type, ioc.value)
    known = ioc.by_environment or attribute_legacy(ioc, key, attribution or {})
    mine = known.get(environment)
    out = {k: v for k, v in props.items() if k != "by_environment"}
    out["sightings"] = mine.sightings if mine else 0
    out["sightings_by_instance"] = dict(mine.sightings_by_instance) if mine else {}
    out["last_sighting"] = mine.last_sighting if mine else None
    out["last_swept_at"] = mine.last_swept_at if mine else None
    return out
