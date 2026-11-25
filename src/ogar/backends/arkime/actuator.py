"""The two Arkime writes OGAR knows: tag sessions, start a packet hunt.

Used only by the approval-gated actuator (``ogar.actuator``). Deleting anything is impossible
from this code: see the hard denylist in :mod:`ogar.backends.arkime.client`.
"""

from __future__ import annotations

from typing import Any

import httpx

from ogar.backends.arkime.client import WRITE_ALLOWLIST, ArkimeHttp
from ogar.config import ArkimeConfig
from ogar.domain.models import TimeRange


class ArkimeWriter:
    def __init__(
        self, config: ArkimeConfig, transport: httpx.AsyncBaseTransport | None = None
    ) -> None:
        self._http = ArkimeHttp(config, WRITE_ALLOWLIST, transport)

    async def add_tags(self, session_ids: list[str], tags: list[str]) -> dict[str, Any]:
        response = await self._http.request(
            "POST",
            "/api/sessions/addtags",
            params={"date": -1},
            json={"tags": ",".join(tags), "ids": ",".join(session_ids)},
        )
        data: dict[str, Any] = response.json()
        return data

    async def create_hunt(
        self, *, name: str, expression: str, search: str, time_range: TimeRange, total: int
    ) -> dict[str, Any]:
        response = await self._http.request(
            "POST",
            "/api/hunt",
            json={
                "name": name,
                "size": 50,
                "search": search,
                "searchType": "ascii",
                "type": "raw",
                "src": True,
                "dst": True,
                "totalSessions": total,
                "query": {
                    "expression": expression,
                    "startTime": int(time_range.start.timestamp()),
                    "stopTime": int(time_range.end.timestamp()),
                },
            },
        )
        data: dict[str, Any] = response.json()
        return data

    async def aclose(self) -> None:
        await self._http.aclose()
