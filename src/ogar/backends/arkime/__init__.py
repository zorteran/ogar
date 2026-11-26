"""Arkime, through the viewer API only."""

from __future__ import annotations

from ogar.backends.arkime.backend import ArkimeBackend
from ogar.config import SourceConfig

__all__ = ["ArkimeBackend", "create_backend"]


def create_backend(cfg: SourceConfig) -> ArkimeBackend:
    return ArkimeBackend(cfg.network.arkime)
