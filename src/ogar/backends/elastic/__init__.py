"""Everything Elastic-specific lives in this package and nowhere else (ADR-004)."""

from __future__ import annotations

from ogar.backends.elastic.backend import ElasticBackend
from ogar.config import Settings

__all__ = ["ElasticBackend", "create_backend"]


def create_backend(settings: Settings) -> ElasticBackend:
    return ElasticBackend(settings.siem.elastic)
