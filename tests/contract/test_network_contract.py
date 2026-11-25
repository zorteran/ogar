"""Contract for NetworkEvidenceBackend (Arkime joins in stage 2)."""

from __future__ import annotations

from datetime import timedelta

import pytest

from ogar.backends.base import BackendError, NetworkEvidenceBackend
from ogar.backends.memory import MemoryNetworkBackend
from ogar.domain.models import TimeRange
from tests.conftest import T0

WINDOW = TimeRange(start=T0 - timedelta(hours=1), end=T0 + timedelta(hours=1))


@pytest.fixture
def net() -> NetworkEvidenceBackend:
    return MemoryNetworkBackend(
        [
            {
                "node": "arkime01",
                "id": f"s{i}",
                "firstPacket": T0 + timedelta(minutes=i),
                "communityId": f"1:abc{i}",
                "ip.dst": "203.0.113.7" if i % 2 else "198.51.100.9",
                "payload": b"GET / HTTP/1.1\r\n" * 4,
            }
            for i in range(6)
        ]
    )


async def test_capabilities_and_fields(net: NetworkEvidenceBackend) -> None:
    caps = await net.capabilities()
    assert caps.community_id is True
    assert {"communityId", "ip.dst"} <= set(await net.fields())


async def test_sessions_filter_limit_and_field_selection(net: NetworkEvidenceBackend) -> None:
    found = await net.sessions("ip.dst == 203.0.113.7", WINDOW, ["communityId"], limit=2)
    assert [(s.node, s.id) for s in found] == [("arkime01", "s1"), ("arkime01", "s3")]
    assert "communityId" in found[0].fields and "ip.dst" not in found[0].fields
    with pytest.raises(BackendError):
        await net.sessions("", WINDOW, ["no.such.field"], limit=1)


async def test_sessions_honour_time_range(net: NetworkEvidenceBackend) -> None:
    narrow = TimeRange(start=T0, end=T0 + timedelta(minutes=2))
    assert len(await net.sessions("", narrow, [], limit=100)) == 2


async def test_unique_counts(net: NetworkEvidenceBackend) -> None:
    values = await net.unique("ip.dst", "", WINDOW, limit=10)
    assert {(v.value, v.count) for v in values} == {("203.0.113.7", 3), ("198.51.100.9", 3)}


async def test_detail_preview_and_bounded_export(net: NetworkEvidenceBackend) -> None:
    detail = await net.session_detail("arkime01", "s2")
    assert detail.fields["communityId"] == "1:abc2"
    assert await net.payload_preview("arkime01", "s2", max_bytes=3) == b"GET"
    assert len(await net.export_pcap("arkime01", ["s1", "s2"], max_bytes=1000)) == 128
    with pytest.raises(BackendError):
        await net.export_pcap("arkime01", ["s1", "s2"], max_bytes=10)
    with pytest.raises(BackendError):
        await net.session_detail("arkime01", "missing")
