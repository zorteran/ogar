"""OpenSearch / PPL - second SIEM backend (stage 7 proof of the abstraction)."""

from __future__ import annotations

from ogar.backends.opensearch.backend import OpenSearchBackend
from ogar.config import Settings

__all__ = ["OpenSearchBackend", "create_backend"]


def create_backend(settings: Settings) -> OpenSearchBackend:
    return OpenSearchBackend(settings.siem.opensearch)
