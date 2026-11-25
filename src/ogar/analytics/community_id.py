"""Community ID v1 (flow hash shared by Zeek, Suricata, Arkime and Elastic endpoint data)."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import struct

PROTOCOLS = {"icmp": 1, "tcp": 6, "udp": 17, "icmp6": 58, "sctp": 132}


def community_id_v1(
    src_ip: str, dst_ip: str, src_port: int, dst_port: int, protocol: int | str = 6, seed: int = 0
) -> str:
    """Direction-independent flow id: ``1:<base64(sha1(seed, ips, proto, 0, ports))>``."""
    proto = PROTOCOLS[protocol.lower()] if isinstance(protocol, str) else protocol
    src = ipaddress.ip_address(src_ip).packed
    dst = ipaddress.ip_address(dst_ip).packed
    sport, dport = struct.pack("!H", src_port), struct.pack("!H", dst_port)
    if (src, sport) > (dst, dport):
        src, dst, sport, dport = dst, src, dport, sport
    digest = hashlib.sha1(  # noqa: S324 - the algorithm is fixed by the Community ID spec
        struct.pack("!H", seed) + src + dst + struct.pack("!BB", proto, 0) + sport + dport
    ).digest()
    return "1:" + base64.b64encode(digest).decode()
