from __future__ import annotations

from ogar.backends.memory.network import MemoryNetworkBackend
from ogar.backends.memory.siem import MemorySiemBackend
from ogar.config import SourceConfig

__all__ = [
    "MemoryNetworkBackend",
    "MemorySiemBackend",
    "create_backend",
    "create_network_backend",
]


def create_backend(cfg: SourceConfig) -> MemorySiemBackend:
    return MemorySiemBackend()


def create_network_backend(cfg: SourceConfig) -> MemoryNetworkBackend:
    return MemoryNetworkBackend()
