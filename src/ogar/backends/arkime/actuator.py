"""The two Arkime writes OGAR knows: tag sessions, start a packet hunt.

Used only by the approval-gated actuator (``ogar.actuator``). Deleting anything is impossible
from this code: see the hard denylist in :mod:`ogar.backends.arkime.client`.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import unquote

import httpx

from ogar.backends.arkime.client import READ_ALLOWLIST, WRITE_ALLOWLIST, ArkimeHttp
from ogar.backends.base import BackendError
from ogar.config import ArkimeConfig
from ogar.domain.models import TimeRange


class ArkimeWriter:
    def __init__(
        self, config: ArkimeConfig, transport: httpx.AsyncBaseTransport | None = None
    ) -> None:
        self._http = ArkimeHttp(config, WRITE_ALLOWLIST, transport)
        self._read = ArkimeHttp(config, READ_ALLOWLIST, transport)

    async def _cookie_token(self) -> str:
        """Token Arkime's hunt endpoints demand in ``x-arkime-cookie``.

        The viewer hands it out as the ``ARKIME-COOKIE`` cookie on ordinary GETs (tagging only
        checks it when a browser cookie is present, hunts always do).
        """
        response = await self._read.request(
            "GET", "/api/sessions", params={"date": -1, "length": 1, "fields": "node"}
        )
        token = response.cookies.get("ARKIME-COOKIE")
        if not token:
            raise BackendError("arkime: viewer did not issue an ARKIME-COOKIE token")
        return unquote(token)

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
            headers={"x-arkime-cookie": await self._cookie_token()},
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
        await self._read.aclose()
