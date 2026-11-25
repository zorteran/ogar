"""In-memory network-evidence backend (stands in for Arkime in tests).

Expression subset: ``field == value`` terms joined with ``&&``; an empty expression matches all.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime
from typing import Any

from ogar.backends.base import (
    BackendError,
    FieldInfo,
    NetCapabilities,
    NetSession,
    UniqueValue,
)
from ogar.domain.models import TimeRange


class MemoryNetworkBackend:
    name = "memory-net"

    def __init__(self, sessions: list[dict[str, Any]] | None = None) -> None:
        #: each session: {"node", "id", "firstPacket" (datetime), "payload" (bytes), ...fields}
        self._sessions = sessions or []

    async def capabilities(self) -> NetCapabilities:
        return NetCapabilities(
            backend=self.name,
            version="0",
            community_id=any("communityId" in s for s in self._sessions),
            pcap_export=True,
            payload_preview=True,
        )

    async def fields(self) -> dict[str, FieldInfo]:
        names = sorted({k for s in self._sessions for k in s if k not in ("payload",)})
        return {n: FieldInfo(name=n, types=("keyword",)) for n in names}

    def _match(self, expression: str, time_range: TimeRange | None) -> list[dict[str, Any]]:
        terms: list[tuple[str, str]] = []
        for part in filter(None, (p.strip() for p in expression.split("&&"))):
            name, sep, value = part.partition("==")
            if not sep:
                raise BackendError(f"unsupported expression term {part!r}")
            terms.append((name.strip(), value.strip().strip('"')))
        out = []
        for sess in self._sessions:
            first: datetime | None = sess.get("firstPacket")
            if time_range and first and not (time_range.start <= first < time_range.end):
                continue
            if all(str(sess.get(name)) == value for name, value in terms):
                out.append(sess)
        return out

    @staticmethod
    def _to_session(sess: dict[str, Any], fields: list[str] | None = None) -> NetSession:
        keep = {
            k: v
            for k, v in sess.items()
            if k not in ("node", "id", "payload")
            and (not fields or k in fields or k in ("firstPacket", "communityId"))
        }
        return NetSession(node=sess["node"], id=sess["id"], fields=keep)

    async def sessions(
        self, expression: str, time_range: TimeRange, fields: list[str], limit: int
    ) -> list[NetSession]:
        known = await self.fields()
        for name in fields:
            if name not in known:
                raise BackendError(f"unknown field {name!r}")
        return [self._to_session(s, fields) for s in self._match(expression, time_range)[:limit]]

    async def unique(
        self, field: str, expression: str, time_range: TimeRange, limit: int
    ) -> list[UniqueValue]:
        counts = Counter(str(s[field]) for s in self._match(expression, time_range) if field in s)
        return [UniqueValue(value=v, count=n) for v, n in counts.most_common(limit)]

    def _find(self, node: str, session_id: str) -> dict[str, Any]:
        for sess in self._sessions:
            if sess["node"] == node and sess["id"] == session_id:
                return sess
        raise BackendError(f"session {node}/{session_id} not found")

    async def session_detail(self, node: str, session_id: str) -> NetSession:
        return self._to_session(self._find(node, session_id))

    async def payload_preview(self, node: str, session_id: str, max_bytes: int) -> bytes:
        payload: bytes = self._find(node, session_id).get("payload", b"")
        return payload[:max_bytes]

    async def export_pcap(self, node: str, session_ids: list[str], max_bytes: int) -> bytes:
        data = b"".join(self._find(node, sid).get("payload", b"") for sid in session_ids)
        if len(data) > max_bytes:
            raise BackendError(f"export of {len(data)} bytes exceeds the limit of {max_bytes}")
        return data

    def deep_link(self, expression: str, time_range: TimeRange) -> str | None:
        return None

    async def aclose(self) -> None:
        return None
