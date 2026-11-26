#!/usr/bin/env python3
"""Generate a small synthetic PCAP for the lab (stdlib only, no captures of real traffic).

Contents, all inside the last ~2 hours so a fresh operation window covers it:
  * HTTP beaconing: 10.10.1.23 -> 203.0.113.7:80, GET /api/v1/checkin every ~60 s
  * DNS: ordinary lookups plus long random labels under t.example-tunnel.test
  * a few ordinary HTTP requests to other servers as background
  * benign inbound (north-south) traffic from external 192.0.2.0/24 clients: HTTPS/HTTP to the
    DMZ web server 10.10.1.25, three long interactive SSH sessions from one admin address to
    10.10.1.50 (srv-02), and a few probes of closed ports answered with RST. Drawn from a
    separate RNG so the flows above are unchanged.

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
WEB = "10.10.1.25"  # DMZ web server (inbound HTTP/HTTPS)
SSH_SERVER = "10.10.1.50"  # srv-02
ADMIN = "192.0.2.200"  # external admin address (inbound SSH)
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
    mac_src, mac_dst = (
        (MAC_A, MAC_B) if src.startswith("10.10.1.") and src != RESOLVER else (MAC_B, MAC_A)
    )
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

    def tcp_flow(
        self,
        ts: float,
        client: str,
        server: str,
        sport: int,
        dport: int,
        exchanges: list[tuple[bool, bytes, float]],
        rng: random.Random,
    ) -> float:
        """Complete TCP session; exchanges are (from_client, payload, delay_before). Returns end ts."""
        syn, ack, psh, fin = 0x02, 0x10, 0x18, 0x11
        c, s = rng.randrange(10**6, 10**9), rng.randrange(10**6, 10**9)

        def seg(t: float, from_client: bool, flags: int, data: bytes = b"") -> None:
            if from_client:
                self.add(
                    t,
                    client,
                    server,
                    6,
                    tcp_segment(client, server, sport, dport, c, s, flags, data),
                )
            else:
                self.add(
                    t,
                    server,
                    client,
                    6,
                    tcp_segment(server, client, dport, sport, s, c, flags, data),
                )

        rtt = 0.02
        seg(ts, True, syn)
        c += 1
        ts += rtt / 2
        seg(ts, False, syn | ack)
        s += 1
        ts += rtt / 2
        seg(ts, True, ack)
        for from_client, data, delay in exchanges:
            ts += delay
            seg(ts, from_client, psh, data)
            if from_client:
                c += len(data)
            else:
                s += len(data)
            ts += rtt / 2
            seg(ts, not from_client, ack)
        ts += 0.01
        seg(ts, True, fin)
        c += 1
        ts += rtt / 2
        seg(ts, False, fin | ack)
        s += 1
        ts += rtt / 2
        seg(ts, True, ack)
        return ts

    def rst_probe(self, ts: float, src: str, dst: str, sport: int, dport: int, seq: int) -> None:
        self.add(ts, src, dst, 6, tcp_segment(src, dst, sport, dport, seq, 0, 0x02))
        self.add(ts + 0.01, dst, src, 6, tcp_segment(dst, src, dport, sport, 0, seq + 1, 0x14))

    def write(self, path: str) -> None:
        with open(path, "wb") as fh:
            fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for ts, frame in sorted(self.packets, key=lambda p: p[0]):
                sec, usec = int(ts), int((ts % 1) * 1_000_000)
                fh.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)) + frame)


def inbound_traffic(w: Writer, start: float) -> None:
    """Benign north-south traffic. Own RNG: must not perturb the draws of the flows above."""
    rng = random.Random("inbound")
    clients = [f"192.0.2.{n}" for n in (17, 44, 63, 88, 102, 131, 154, 187)]
    for client in clients:  # a few complete web sessions per external client
        for _ in range(rng.randrange(2, 4)):
            ts = start + rng.uniform(30, 3400)
            sport = rng.randrange(32768, 60999)
            if rng.random() < 0.7:  # HTTPS: opaque TLS-like records
                hello = b"\x16\x03\x01" + struct.pack("!H", 200) + rng.randbytes(200)
                reply = b"\x16\x03\x03" + struct.pack("!H", 1200) + rng.randbytes(1200)
                data = b"\x17\x03\x03" + struct.pack("!H", 300) + rng.randbytes(300)
                page = b"\x17\x03\x03" + struct.pack("!H", 1400) + rng.randbytes(1400)
                ex = [(True, hello, 0.0), (False, reply, 0.03), (True, data, 0.05),
                      (False, page, 0.04)]  # fmt: skip
                w.tcp_flow(ts, client, WEB, sport, 443, ex, rng)
            else:
                req = (b"GET /index.html HTTP/1.1\r\nHost: portal.example.test\r\n"
                       b"User-Agent: Mozilla/5.0 (X11; Linux x86_64)\r\nAccept: */*\r\n\r\n")  # fmt: skip
                body = b"<html>portal</html>"
                resp = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                        + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)  # fmt: skip
                w.tcp_flow(ts, client, WEB, sport, 80, [(True, req, 0.0), (False, resp, 0.03)], rng)
    # three interactive SSH logins from one admin address, spread over the capture
    for begin, duration in ((240, 95), (1500, 180), (2900, 55)):
        ts = start + begin + rng.uniform(0, 20)
        ex: list[tuple[bool, bytes, float]] = [
            (True, b"SSH-2.0-OpenSSH_9.6\r\n", 0.0),
            (False, b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n", 0.02),
            (True, rng.randbytes(1100), 0.02),
            (False, rng.randbytes(1500), 0.03),
            (True, rng.randbytes(120), 0.02),
            (False, rng.randbytes(60), 0.02),
        ]
        elapsed = 0.0
        while elapsed < duration:  # keystrokes / output bursts with human-scale gaps
            gap = rng.uniform(1.0, 9.0)
            elapsed += gap
            if rng.random() < 0.55:
                ex.append((True, rng.randbytes(rng.randrange(36, 100)), gap))
            else:
                ex.append((False, rng.randbytes(rng.randrange(100, 900)), gap))
        w.tcp_flow(ts, ADMIN, SSH_SERVER, rng.randrange(32768, 60999), 22, ex, rng)
    # background noise: a few probes of closed ports, answered with RST
    for src, dport in (("192.0.2.211", 23), ("192.0.2.211", 8080), ("192.0.2.233", 2323),
                       ("192.0.2.233", 5555), ("192.0.2.233", 81)):  # fmt: skip
        w.rst_probe(
            start + rng.uniform(100, 3500),
            src,
            WEB,
            rng.randrange(32768, 60999),
            dport,
            rng.randrange(10**9),
        )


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
    inbound_traffic(w, start)
    w.write(args.out)
    print(f"wrote {len(w.packets)} packets to {args.out}")


if __name__ == "__main__":
    main()
