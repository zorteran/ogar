"""Backend factory. Implementations are imported lazily by name so that no other module has a
static dependency on a concrete backend (enforced by import-linter)."""

from __future__ import annotations

import importlib
from typing import Any, cast

from ogar.backends.base import NetworkEvidenceBackend, SiemBackend
from ogar.config import Settings, SourceConfig

_SIEM_FACTORIES = {
    "elastic": "ogar.backends.elastic:create_backend",
    "opensearch": "ogar.backends.opensearch:create_backend",
    "memory": "ogar.backends.memory:create_backend",
}


def create_siem_backend(cfg: SourceConfig) -> SiemBackend:
    spec = _SIEM_FACTORIES[cfg.siem.backend]
    module_name, _, attr = spec.partition(":")
    factory = getattr(importlib.import_module(module_name), attr)
    return cast(SiemBackend, factory(cfg))


_NETWORK_FACTORIES = {
    "arkime": "ogar.backends.arkime:create_backend",
    "memory": "ogar.backends.memory:create_network_backend",
}


def create_network_backend(cfg: SourceConfig) -> NetworkEvidenceBackend | None:
    """Network-evidence backend (Arkime) of one source, or None when not configured."""
    name = cfg.network.backend
    if name is None:
        return None
    module_name, _, attr = _NETWORK_FACTORIES[name].partition(":")
    factory = getattr(importlib.import_module(module_name), attr)
    return cast(NetworkEvidenceBackend, factory(cfg))


def create_arkime_writer(settings: Settings, source: str | None = None) -> Any:
    """Write client for the Arkime of ``source`` (None = primary of the default environment) -
    only the approval-gated actuator may call this."""
    module = importlib.import_module("ogar.backends.arkime.actuator")
    name = source or settings.primary_source()
    return module.ArkimeWriter(settings.source(name).network.arkime)


def create_kibana_rule_writer(settings: Settings, source: str | None = None) -> Any:
    """Kibana rule writer of ``source`` - only the approval-gated actuator may call this."""
    module = importlib.import_module("ogar.backends.elastic.actuator")
    return module.KibanaRuleWriter(settings, source=source)
