"""The one Kibana write OGAR knows: create a *disabled* detection rule in an allow-listed space.

Only the approval-gated actuator calls this. Updating, enabling, deleting or bulk actions on
rules are not implemented and not on the allowlist.
"""

from __future__ import annotations

import re
from typing import Any

import httpx

from ogar.backends.base import BackendError, WriteBlockedError
from ogar.backends.http import tls_verify, warn_if_unverified
from ogar.config import Settings

_CREATE = re.compile(r"/s/([a-z0-9_\-]+)/api/detection_engine/rules")


class KibanaRuleWriter:
    def __init__(
        self,
        settings: Settings,
        transport: httpx.AsyncBaseTransport | None = None,
        source: str | None = None,
    ):
        name = source or settings.primary_source()
        try:
            cfg = settings.source(name).siem.elastic
        except KeyError as exc:
            raise BackendError(f"source {name!r} is not configured") from exc
        key = settings.detection.kibana_write_api_key
        if not cfg.kibana_url:
            raise BackendError(
                f"source {name!r} has no Kibana configured (kibana_url): rules cannot be "
                "created there"
            )
        if key is None:
            raise BackendError("detection.kibana_write_api_key is required")
        self._spaces = set(settings.detection.kibana_spaces_allowlist)
        verify = tls_verify(cfg.ca_path, cfg.verify_tls)
        warn_if_unverified(cfg.kibana_url, verify)
        self._client = httpx.AsyncClient(
            base_url=cfg.kibana_url.rstrip("/"),
            headers={"Authorization": f"ApiKey {key.get_secret_value()}", "kbn-xsrf": "ogar"},
            verify=verify,
            transport=transport,
            trust_env=False,
            timeout=60,
        )

    async def create_rule(self, space: str, rule: dict[str, Any]) -> dict[str, Any]:
        path = f"/s/{space}/api/detection_engine/rules"
        match = _CREATE.fullmatch(path)
        if match is None or space not in self._spaces:
            raise WriteBlockedError(
                f"Kibana space {space!r} is not on the allowlist ({sorted(self._spaces) or 'empty'})"
            )
        payload = dict(rule) | {"enabled": False}  # never enabled by OGAR, whatever was asked
        try:
            response = await self._client.post(path, json=payload)
        except httpx.HTTPError as exc:
            raise BackendError(f"kibana: {type(exc).__name__}: {exc}") from exc
        if response.status_code >= 400:
            raise BackendError(f"kibana: HTTP {response.status_code}: {response.text[:400]}")
        data: dict[str, Any] = response.json()
        return {
            "id": data.get("id"),
            "rule_id": data.get("rule_id"),
            "enabled": data.get("enabled"),
            "space": space,
        }

    async def aclose(self) -> None:
        await self._client.aclose()
