"""Arkime, through the viewer API only."""

from __future__ import annotations

from ogar.backends.arkime.backend import ArkimeBackend
from ogar.config import Settings

__all__ = ["ArkimeBackend", "create_backend"]


def create_backend(settings: Settings) -> ArkimeBackend:
    return ArkimeBackend(settings.network.arkime)
