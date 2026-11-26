"""Arkime viewer API client. Reads only; writes live in :mod:`ogar.backends.arkime.actuator`.

Same idea as the Elastic transport: a ``(method, path)`` allowlist checked before anything is
sent. Nothing here can tag, hunt or delete. Arkime's own indices are never touched directly.
"""

from __future__ import annotations

import re
from typing import Any

import httpx

from ogar.backends.base import BackendError, WriteBlockedError
from ogar.config import ArkimeConfig

_SEG = r"[A-Za-z0-9_.@\-]+"

READ_ALLOWLIST: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("GET", re.compile(r"/api/fields")),
    ("GET", re.compile(r"/api/sessions")),
    ("GET", re.compile(r"/api/unique")),
    ("GET", re.compile(r"/api/spiview")),
    ("GET", re.compile(rf"/api/session/raw/{_SEG}/{_SEG}")),
    ("GET", re.compile(r"/api/sessions/pcap/sessions\.pcap")),
    ("GET", re.compile(r"/api/hunts")),
)

#: the only two writes OGAR may ever make, and only through the approval-gated actuator
WRITE_ALLOWLIST: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("POST", re.compile(r"/api/sessions/addtags")),
    ("POST", re.compile(r"/api/hunt")),
)

#: never, under any approval: anything that removes data or changes users/settings
HARD_DENY = re.compile(
    r"(delete|remove|removetags|/api/user|/api/users|/api/cron|/api/view|/api/shortcut|"
    r"/api/notifier|/api/esadmin|/api/estasks|/api/esindices|/api/esshards|/api/histories|"
    r"/api/sessions/send|/api/sessions/receive|/api/upload)",
    re.IGNORECASE,
)


def check_request(
    method: str, path: str, allowlist: tuple[tuple[str, re.Pattern[str]], ...]
) -> None:
    method = method.upper()
    bad_path = any(seg in (".", "..") for seg in path.split("/")) or "%" in path
    if method == "DELETE" or HARD_DENY.search(path) or bad_path:
        raise WriteBlockedError(f"{method} {path} is on the Arkime hard denylist")
    if not any(m == method and p.fullmatch(path) for m, p in allowlist):
        raise WriteBlockedError(f"{method} {path} is not on the Arkime allowlist")


def make_auth(config: ArkimeConfig) -> tuple[httpx.Auth | None, dict[str, str]]:
    password = config.password.get_secret_value() if config.password else ""
    if config.auth == "digest":
        return httpx.DigestAuth(config.username or "", password), {}
    if config.auth == "basic":
        return httpx.BasicAuth(config.username or "", password), {}
    if config.auth == "header":
        if not config.header_name or not config.header_value:
            raise BackendError("arkime auth=header needs header_name and header_value")
        return None, {config.header_name: config.header_value.get_secret_value()}
    return None, {}


class ArkimeHttp:
    def __init__(
        self,
        config: ArkimeConfig,
        allowlist: tuple[tuple[str, re.Pattern[str]], ...],
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        auth, headers = make_auth(config)
        self._allowlist = allowlist
        self._client = httpx.AsyncClient(
            base_url=config.url.rstrip("/"),
            auth=auth,
            headers=headers,
            verify=str(config.ca_path) if config.ca_path else config.verify_tls,
            transport=transport,
            trust_env=False,
            timeout=60,
        )

    async def request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> httpx.Response:
        check_request(method, path, self._allowlist)
        try:
            response = await self._client.request(
                method, path, params=params, json=json, headers=headers
            )
        except httpx.HTTPError as exc:
            raise BackendError(f"arkime: {type(exc).__name__}: {exc}") from exc
        if response.status_code >= 400:
            raise BackendError(f"arkime: HTTP {response.status_code}: {response.text[:300]}")
        return response

    async def aclose(self) -> None:
        await self._client.aclose()
