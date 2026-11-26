"""OpenSearch / PPL - second SIEM backend (stage 7 proof of the abstraction)."""

from __future__ import annotations

from ogar.backends.opensearch.backend import OpenSearchBackend
from ogar.config import SourceConfig

__all__ = ["OpenSearchBackend", "create_backend"]


def create_backend(cfg: SourceConfig) -> OpenSearchBackend:
    return OpenSearchBackend(cfg.siem.opensearch)
