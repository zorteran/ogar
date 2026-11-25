"""Backend factory. Implementations are imported lazily by name so that no other module has a
static dependency on a concrete backend (enforced by import-linter)."""

from __future__ import annotations

import importlib
from typing import Any, cast

from ogar.backends.base import NetworkEvidenceBackend, SiemBackend
from ogar.config import Settings

_SIEM_FACTORIES = {
    "elastic": "ogar.backends.elastic:create_backend",
    "opensearch": "ogar.backends.opensearch:create_backend",
    "memory": "ogar.backends.memory:create_backend",
}


def create_siem_backend(settings: Settings) -> SiemBackend:
    spec = _SIEM_FACTORIES[settings.siem.backend]
    module_name, _, attr = spec.partition(":")
    factory = getattr(importlib.import_module(module_name), attr)
    return cast(SiemBackend, factory(settings))


_NETWORK_FACTORIES = {
    "arkime": "ogar.backends.arkime:create_backend",
    "memory": "ogar.backends.memory:create_network_backend",
}


def create_network_backend(settings: Settings) -> NetworkEvidenceBackend | None:
    """Network-evidence backend (Arkime), or None when not configured."""
    name = settings.network.backend
    if name is None:
        return None
    module_name, _, attr = _NETWORK_FACTORIES[name].partition(":")
    factory = getattr(importlib.import_module(module_name), attr)
    return cast(NetworkEvidenceBackend, factory(settings))


def create_arkime_writer(settings: Settings) -> Any:
    """Write client for Arkime - only the approval-gated actuator may call this."""
    module = importlib.import_module("ogar.backends.arkime.actuator")
    return module.ArkimeWriter(settings.network.arkime)


def create_kibana_rule_writer(settings: Settings) -> Any:
    """Kibana rule writer - only the approval-gated actuator may call this."""
    module = importlib.import_module("ogar.backends.elastic.actuator")
    return module.KibanaRuleWriter(settings)
