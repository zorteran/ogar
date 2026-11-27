"""Backend factory. Implementations are imported lazily by name so that no other module has a
static dependency on a concrete backend (enforced by import-linter)."""

from __future__ import annotations

import importlib
from typing import Any, cast

from ogar.backends.base import NetworkEvidenceBackend, SiemBackend
from ogar.config import ArkimeConfig, NetworkConfig, Settings, SourceConfig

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


def create_sensor_network_backend(cfg: ArkimeConfig) -> NetworkEvidenceBackend:
    """Arkime of one remote cluster (sensor) of a source (ADR-015)."""
    module_name, _, attr = _NETWORK_FACTORIES["arkime"].partition(":")
    factory = getattr(importlib.import_module(module_name), attr)
    return cast(
        NetworkEvidenceBackend,
        factory(SourceConfig(network=NetworkConfig(backend="arkime", arkime=cfg))),
    )


def create_network_backends(
    cfg: SourceConfig,
) -> dict[str | None, NetworkEvidenceBackend]:
    """Every network-evidence backend of a source: ``None`` = its local data, an alias = the
    Arkime of that remote cluster."""
    out: dict[str | None, NetworkEvidenceBackend] = {}
    if (local := create_network_backend(cfg)) is not None:
        out[None] = local
    for alias, arkime in cfg.network.sensors.items():
        out[alias] = create_sensor_network_backend(arkime)
    return out


def create_arkime_writer(
    settings: Settings, source: str | None = None, cluster: str | None = None
) -> Any:
    """Write client for the Arkime of ``source`` (None = primary of the default environment),
    or of its remote cluster ``cluster`` (a sensor) - only the approval-gated actuator may
    call this. A cluster without its own Arkime is an error, never another instance."""
    module = importlib.import_module("ogar.backends.arkime.actuator")
    name = source or settings.primary_source()
    network = settings.source(name).network
    if cluster is None:
        return module.ArkimeWriter(network.arkime)
    if cluster not in network.sensors:
        raise ValueError(f"no Arkime is configured for cluster {cluster!r} of source {name!r}")
    return module.ArkimeWriter(network.sensors[cluster])


def create_kibana_rule_writer(settings: Settings, source: str | None = None) -> Any:
    """Kibana rule writer of ``source`` - only the approval-gated actuator may call this."""
    module = importlib.import_module("ogar.backends.elastic.actuator")
    return module.KibanaRuleWriter(settings, source=source)
