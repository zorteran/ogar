from __future__ import annotations

from ogar.backends.memory.network import MemoryNetworkBackend
from ogar.backends.memory.siem import MemorySiemBackend
from ogar.config import Settings

__all__ = ["MemoryNetworkBackend", "MemorySiemBackend", "create_backend"]


def create_backend(settings: Settings) -> MemorySiemBackend:
    return MemorySiemBackend()
