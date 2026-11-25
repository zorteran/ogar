"""Read-only HTTP client shared by the SIEM backends (Elasticsearch, Kibana, OpenSearch).

Second, independent safety layer under the guard: every request is checked against an
allowlist of ``(method, path)`` shapes *before* it is sent. Anything else raises
:class:`WriteBlockedError` and never reaches the network. The third layer is the API key's
read-only role on the cluster itself.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote

import httpx

from ogar.backends.base import BackendError, WriteBlockedError

# An index expression as one path segment: no slash, no leading underscore (API namespaces).
_T = r"(?!_)[A-Za-z0-9_.\-*:,]+"

ES_ALLOWLIST: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("GET", re.compile(r"/")),
    ("POST", re.compile(r"/_query")),
    ("POST", re.compile(rf"/{_T}/_eql/search")),
    ("POST", re.compile(rf"/{_T}/_search")),
    ("GET", re.compile(rf"/{_T}/_field_caps")),
    ("GET", re.compile(rf"/_resolve/index/{_T}")),
    ("GET", re.compile(rf"/_data_stream(/{_T})?")),
)

KIBANA_ALLOWLIST: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("GET", re.compile(r"(/s/[a-z0-9_\-]+)?/api/status")),
    ("GET", re.compile(r"(/s/[a-z0-9_\-]+)?/api/detection_engine/rules/_find")),
)

# Query-string parameters that could turn a read into something else are never sent.
_FORBIDDEN_PARAMS = frozenset(
    {"pipeline", "refresh", "scroll", "keep_alive", "wait_for_active_shards"}
)


def check_allowed(
    method: str, path: str, allowlist: tuple[tuple[str, re.Pattern[str]], ...]
) -> None:
    segments = path.split("/")
    traversal = any(seg in (".", "..") for seg in segments) or "%" in path or "\\" in path
    if not traversal and any(m == method and p.fullmatch(path) for m, p in allowlist):
        return
    raise WriteBlockedError(f"{method} {path} is not on the read-only allowlist")


class ReadOnlyHttp:
    def __init__(
        self,
        base_url: str,
        allowlist: tuple[tuple[str, re.Pattern[str]], ...],
        *,
        api_key: str | None = None,
        verify: bool | str = True,
        extra_headers: dict[str, str] | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        headers = {"Accept": "application/json", **(extra_headers or {})}
        if api_key:
            headers["Authorization"] = f"ApiKey {api_key}"
        self._allowlist = allowlist
        self._client = httpx.AsyncClient(
            base_url=base_url.rstrip("/"),
            headers=headers,
            verify=verify,
            transport=transport,
            trust_env=False,  # never pick up proxies from the environment (air-gap)
        )

    async def request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
        timeout_s: float = 60.0,
    ) -> httpx.Response:
        method = method.upper()
        check_allowed(method, path, self._allowlist)
        if params and _FORBIDDEN_PARAMS & set(params):
            raise WriteBlockedError(f"forbidden query parameters: {sorted(params)}")
        try:
            return await self._client.request(
                method, quote(path, safe="/*,:"), params=params, json=json, timeout=timeout_s
            )
        except httpx.HTTPError as exc:
            raise BackendError(f"{type(exc).__name__}: {exc}") from exc

    async def aclose(self) -> None:
        await self._client.aclose()


def error_reason(response: httpx.Response) -> str:
    """Best-effort extraction of the human-readable reason from an ES/Kibana error body."""
    try:
        body = response.json()
    except ValueError:
        return f"HTTP {response.status_code}: {response.text[:300]}"
    err = body.get("error") if isinstance(body, dict) else None
    if isinstance(err, dict):
        root = (err.get("root_cause") or [{}])[0]
        return str(root.get("reason") or err.get("reason") or err)
    return str(err or body.get("message") or body)[:500]
