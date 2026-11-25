"""Backend factory. Implementations are imported lazily by name so that no other module has a
static dependency on a concrete backend (enforced by import-linter)."""

from __future__ import annotations

import importlib
from typing import cast

from ogar.backends.base import SiemBackend
from ogar.config import Settings

_SIEM_FACTORIES = {
    "elastic": "ogar.backends.elastic:create_backend",
    "memory": "ogar.backends.memory:create_backend",
}


def create_siem_backend(settings: Settings) -> SiemBackend:
    spec = _SIEM_FACTORIES[settings.siem.backend]
    module_name, _, attr = spec.partition(":")
    factory = getattr(importlib.import_module(module_name), attr)
    return cast(SiemBackend, factory(settings))
