"""Arkime implementation of :class:`ogar.backends.base.NetworkEvidenceBackend` (viewer API)."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlencode

import httpx

from ogar.backends.arkime.client import READ_ALLOWLIST, ArkimeHttp
from ogar.backends.base import (
    BackendError,
    FieldInfo,
    NetCapabilities,
    NetSession,
    UniqueValue,
)
from ogar.config import ArkimeConfig
from ogar.domain.models import TimeRange

COMMUNITY_ID_DB_FIELD = "network.community_id"
#: database fields always requested, so every session can be turned into a net_session_ref
BASE_FIELDS = (
    "firstPacket", "lastPacket", "node", "ipProtocol", "source.ip", "source.port",
    "destination.ip", "destination.port", "network.bytes", "network.community_id",
)  # fmt: skip


_HUNT_KEYS = (
    "id", "name", "status", "search", "searchType", "type", "userId", "created",
    "totalSessions", "searchedSessions", "matchedSessions", "errors",
)  # fmt: skip


def _flatten(obj: dict[str, Any], prefix: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in obj.items():
        name = f"{prefix}{key}"
        if isinstance(value, dict):
            out.update(_flatten(value, name + "."))
        elif value not in (None, [], {}):
            out[name] = value
    return out


def _time(time_range: TimeRange) -> dict[str, Any]:
    return {
        "startTime": int(time_range.start.timestamp()),
        "stopTime": int(time_range.end.timestamp()) + 1,
    }


class ArkimeBackend:
    name = "arkime"

    def __init__(
        self, config: ArkimeConfig, transport: httpx.AsyncBaseTransport | None = None
    ) -> None:
        self._cfg = config
        self._http = ArkimeHttp(config, READ_ALLOWLIST, transport)
        self._fields: dict[str, FieldInfo] | None = None
        self._db_fields: dict[str, str] = {}  # expression name -> database field

    async def fields(self) -> dict[str, FieldInfo]:
        """Search fields as Arkime itself reports them (never hard-coded)."""
        if self._fields is None:
            data = (await self._http.request("GET", "/api/fields")).json()
            items = data.values() if isinstance(data, dict) else data
            fields: dict[str, FieldInfo] = {}
            for item in items:
                if not isinstance(item, dict) or not item.get("exp"):
                    continue
                exp = str(item["exp"])
                fields[exp] = FieldInfo(name=exp, types=(str(item.get("type", "unknown")),))
                if item.get("dbField"):
                    self._db_fields[exp] = str(item["dbField"])
            self._fields = fields
        return self._fields

    async def capabilities(self) -> NetCapabilities:
        await self.fields()
        return NetCapabilities(
            backend=self.name,
            community_id=COMMUNITY_ID_DB_FIELD in self._db_fields.values(),
            pcap_export=True,
            payload_preview=True,
            deep_links=True,
        )

    async def community_id_expression(self) -> str | None:
        await self.fields()
        return next(
            (exp for exp, db in self._db_fields.items() if db == COMMUNITY_ID_DB_FIELD), None
        )

    def _session(self, raw: dict[str, Any]) -> NetSession:
        flat = _flatten({k: v for k, v in raw.items() if k not in ("id", "node", "fileId")})
        return NetSession(node=str(raw.get("node", "")), id=str(raw.get("id", "")), fields=flat)

    async def sessions(
        self, expression: str, time_range: TimeRange, fields: list[str], limit: int
    ) -> list[NetSession]:
        await self.fields()
        wanted = list(BASE_FIELDS) + [self._db_fields.get(f, f) for f in fields]
        params = _time(time_range) | {
            "length": limit,
            "fields": ",".join(dict.fromkeys(wanted)),
            "order": "firstPacket:asc",
        }
        if expression.strip():
            params["expression"] = expression
        data = (await self._http.request("GET", "/api/sessions", params=params)).json()
        if data.get("error"):
            raise BackendError(f"arkime: {data['error']}")
        return [self._session(raw) for raw in data.get("data", [])]

    async def unique(
        self, field: str, expression: str, time_range: TimeRange, limit: int
    ) -> list[UniqueValue]:
        params = _time(time_range) | {"exp": field, "counts": 1}
        if expression.strip():
            params["expression"] = expression
        text = (await self._http.request("GET", "/api/unique", params=params)).text
        out: list[UniqueValue] = []
        for line in text.splitlines():
            value, sep, count = line.rpartition(", ")
            if sep and count.strip().isdigit():
                out.append(UniqueValue(value=value, count=int(count)))
        out.sort(key=lambda v: -v.count)
        return out[:limit]

    async def session_detail(self, node: str, session_id: str) -> NetSession:
        params = {"date": -1, "ids": session_id, "length": 1}
        data = (await self._http.request("GET", "/api/sessions", params=params)).json()
        rows = [r for r in data.get("data", []) if r.get("id") == session_id]
        if not rows:
            raise BackendError(f"arkime: session {node}/{session_id} not found")
        return self._session(rows[0])

    async def payload_preview(self, node: str, session_id: str, max_bytes: int) -> bytes:
        response = await self._http.request(
            "GET", f"/api/session/raw/{node}/{session_id}", params={"type": "src"}
        )
        return response.content[:max_bytes]

    async def export_pcap(self, node: str, session_ids: list[str], max_bytes: int) -> bytes:
        if len(session_ids) > self._cfg.max_pcap_sessions:
            raise BackendError(
                f"arkime: {len(session_ids)} sessions exceed the limit of "
                f"{self._cfg.max_pcap_sessions} per export"
            )
        response = await self._http.request(
            "GET",
            "/api/sessions/pcap/sessions.pcap",
            params={"date": -1, "ids": ",".join(session_ids), "segments": "no"},
        )
        limit = min(max_bytes, self._cfg.max_pcap_bytes)
        if len(response.content) > limit:
            raise BackendError(
                f"arkime: PCAP of {len(response.content)} bytes exceeds the limit of {limit}"
            )
        return response.content

    async def hunts(self) -> list[dict[str, Any]]:
        """Packet-search jobs on the viewer, with status and match counts (read only)."""
        data = (await self._http.request("GET", "/api/hunts", params={"length": 100})).json()
        if not isinstance(data, dict) or data.get("success") is False:
            raise BackendError(f"arkime: {data.get('text') if isinstance(data, dict) else data}")
        return [
            {k: h.get(k) for k in _HUNT_KEYS} for h in data.get("data", []) if isinstance(h, dict)
        ]

    def deep_link(self, expression: str, time_range: TimeRange) -> str | None:
        query = urlencode(_time(time_range) | {"expression": expression})
        return f"{self._cfg.url.rstrip('/')}/sessions?{query}"

    async def aclose(self) -> None:
        await self._http.aclose()
