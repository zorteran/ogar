#!/usr/bin/env python3
"""Generate a small synthetic PCAP for the lab (stdlib only, no captures of real traffic).

Contents, all inside the last ~2 hours so a fresh operation window covers it:
  * HTTP beaconing: 10.10.1.23 -> 203.0.113.7:80, GET /api/v1/checkin every ~60 s
  * DNS: ordinary lookups plus long random labels under t.example-tunnel.test
  * a few ordinary HTTP requests to other servers as background

Usage: gen_sample_pcap.py OUT.pcap [--seed N] [--baseline]
"""

from __future__ import annotations

import argparse
import random
import socket
import struct
import time

CLIENT = "10.10.1.23"
RESOLVER = "10.10.1.1"
C2 = "203.0.113.7"
MAC_A = bytes.fromhex("020000000001")
MAC_B = bytes.fromhex("020000000002")


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ip_packet(src: str, dst: str, proto: int, payload: bytes, ident: int) -> bytes:
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, 20 + len(payload), ident & 0xFFFF, 0x4000, 64, proto, 0,
        socket.inet_aton(src), socket.inet_aton(dst),
    )  # fmt: skip
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    mac_src, mac_dst = (MAC_A, MAC_B) if src.startswith("10.10.1.2") else (MAC_B, MAC_A)
    return mac_dst + mac_src + b"\x08\x00" + header + payload


def tcp_segment(
    src: str, dst: str, sport: int, dport: int, seq: int, ack: int, flags: int, data: bytes = b""
) -> bytes:
    header = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0)
    pseudo = (
        socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, 6, 20 + len(data))
    )
    csum = checksum(pseudo + header + data)
    return header[:16] + struct.pack("!H", csum) + header[18:] + data


def udp_datagram(sport: int, dport: int, data: bytes) -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data


def dns_name(name: str) -> bytes:
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"


class Writer:
    def __init__(self) -> None:
        self.packets: list[tuple[float, bytes]] = []
        self.ident = 1

    def add(self, ts: float, src: str, dst: str, proto: int, payload: bytes) -> None:
        self.packets.append((ts, ip_packet(src, dst, proto, payload, self.ident)))
        self.ident += 1

    def http(self, ts: float, server: str, sport: int, host: str, uri: str, body: bytes) -> None:
        request = (
            f"GET {uri} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (lab)\r\n"
            "Accept: */*\r\n\r\n"
        ).encode()
        response = (
            f"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
            f"Content-Length: {len(body)}\r\n\r\n"
        ).encode() + body
        c, s = 1000, 5000
        syn, ack, psh, fin = 0x02, 0x10, 0x18, 0x11
        steps = [
            (CLIENT, server, sport, 80, c, 0, syn, b""),
            (server, CLIENT, 80, sport, s, c + 1, syn | ack, b""),
            (CLIENT, server, sport, 80, c + 1, s + 1, ack, b""),
            (CLIENT, server, sport, 80, c + 1, s + 1, psh, request),
            (server, CLIENT, 80, sport, s + 1, c + 1 + len(request), ack, b""),
            (server, CLIENT, 80, sport, s + 1, c + 1 + len(request), psh, response),
            (CLIENT, server, sport, 80, c + 1 + len(request), s + 1 + len(response), ack, b""),
            (CLIENT, server, sport, 80, c + 1 + len(request), s + 1 + len(response), fin, b""),
            (server, CLIENT, 80, sport, s + 1 + len(response), c + 2 + len(request), fin, b""),
            (CLIENT, server, sport, 80, c + 2 + len(request), s + 2 + len(response), ack, b""),
        ]
        for i, (src, dst, sp, dp, seq, ackn, flags, data) in enumerate(steps):
            self.add(
                ts + i * 0.004, src, dst, 6, tcp_segment(src, dst, sp, dp, seq, ackn, flags, data)
            )

    def dns(self, ts: float, sport: int, txid: int, name: str, answer: str) -> None:
        question = dns_name(name) + struct.pack("!HH", 1, 1)
        query = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + question
        rr = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(answer)
        reply = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0) + question + rr
        self.add(ts, CLIENT, RESOLVER, 17, udp_datagram(sport, 53, query))
        self.add(ts + 0.002, RESOLVER, CLIENT, 17, udp_datagram(53, sport, reply))

    def write(self, path: str) -> None:
        with open(path, "wb") as fh:
            fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for ts, frame in sorted(self.packets, key=lambda p: p[0]):
                sec, usec = int(ts), int((ts % 1) * 1_000_000)
                fh.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)) + frame)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out")
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument(
        "--baseline", action="store_true", help="benign traffic only (no beacon, no tunnelling)"
    )
    args = parser.parse_args()
    rng = random.Random(args.seed)
    start = time.time() - 2 * 3600
    w = Writer()
    port = 40000
    for i in range(0 if args.baseline else 60):  # beacon, 60 s +- 2 s jitter
        w.http(start + i * 60 + rng.uniform(-2, 2), C2, port, "cdn-update.example.test",
               f"/api/v1/checkin?id={rng.randrange(10**6)}", rng.randbytes(48))  # fmt: skip
        port += 1
    for i in range(12):  # background browsing
        server = f"198.51.100.{rng.randrange(10, 60)}"
        w.http(start + rng.uniform(0, 3500), server, port, f"www{i}.example.test", "/index.html",
               b"<html>ok</html>")  # fmt: skip
        port += 1
    txid = 1
    for i in range(40):  # ordinary DNS
        w.dns(start + rng.uniform(0, 3500), 50000 + txid, txid, f"www{i % 12}.example.test",
              f"198.51.100.{10 + i % 50}")  # fmt: skip
        txid += 1
    for i in range(0 if args.baseline else 120):  # tunnelling-like DNS
        label = "".join(rng.choices("abcdefghijklmnopqrstuvwxyz0123456789", k=48))
        w.dns(start + 600 + i * 5 + rng.uniform(0, 1), 50000 + txid, txid,
              f"{label}.t.example-tunnel.test", "203.0.113.53")  # fmt: skip
        txid += 1
    w.write(args.out)
    print(f"wrote {len(w.packets)} packets to {args.out}")


if __name__ == "__main__":
    main()
