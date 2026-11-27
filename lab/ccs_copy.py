#!/usr/bin/env python3
"""Copy a per-sensor slice of the main lab cluster's filebeat data into a sensor cluster (lab only).

Reads from the MAIN cluster (never modifies it) and writes into the SENSOR cluster's
``filebeat-*`` data stream, after copying the data stream's index template so the mapping is the
same. Stdlib only. Used by lab/setup_ccs.sh.

Every sensor sees a different network segment (deterministic, from the same source data):

  sonda01  workstation segment 10.10.1.23 + resolver + the C2 range 203.0.113.0/24
           -> HTTP beacon to 203.0.113.7, DNS tunnelling, emulation traffic
  sonda02  DMZ: web server 10.10.1.25 and srv-02 10.10.1.50 with their external 192.0.2.0/24 peers
           -> inbound port probes, admin SSH sessions, ordinary inbound HTTPS/HTTP
  sonda03  branch office 10.10.3.0/24, BENIGN traffic only: a deterministic address remap
           (10.10.1.23->10.10.3.23, 10.10.1.1->10.10.3.1, 10.10.1.25->10.10.3.25) of ordinary
           browsing, benign DNS lookups and inbound web traffic; nothing from the scenarios
           (no 203.0.113.0/24, no tunnel DNS, no probes, no SSH). One client holds all the
           scenarios in the source data, so a third, scenario-free segment cannot be cut out
           without remapping; community IDs and addresses embedded in the raw
           ``event.original`` are rewritten to match.

``observer.name`` (and ``observer.hostname`` when present) is set per sensor. Timestamps are
untouched, so every sensor covers the window the main cluster's data covers.

Idempotent: the sensor's data stream is rebuilt from scratch on every run (it only holds
lab-generated copies), so a second run yields exactly the same documents, never duplicates.

Usage: ccs_copy.py [--name sonda01] [--main http://127.0.0.1:9200] [--sensor http://127.0.0.1:9201]
                   [--password ...] [--source 'filebeat-*'] [--max-docs 10000] [--dry-run]
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import json
import os
import re
import socket
import struct
import urllib.error
import urllib.request

DATASTREAM = "filebeat-9.3.0"

OBSERVERS = {"sonda01": "sonda-lab-01", "sonda02": "sonda-lab-02", "sonda03": "sonda-lab-03"}

IPV4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.]*\d)")
WORKSTATION = "10.10.1.23"
C2_NET = ipaddress.ip_network("203.0.113.0/24")
WEB_NET = ipaddress.ip_network("198.51.100.0/24")  # ordinary web destinations
DMZ = {"10.10.1.25", "10.10.1.50"}
SCANNERS = {"192.0.2.233", "192.0.2.211"}  # probe addresses: never part of the benign sensor
BRANCH_REMAP = {"10.10.1.23": "10.10.3.23", "10.10.1.1": "10.10.3.1", "10.10.1.25": "10.10.3.25"}


def doc_ips(source: dict) -> set[str]:
    """Every IPv4 address that appears anywhere in the document (including event.original)."""
    return set(IPV4.findall(json.dumps(source)))


def in_net(ip: str, net: ipaddress.IPv4Network) -> bool:
    return ipaddress.ip_address(ip) in net


def event_type(source: dict) -> str:
    return str(source.get("suricata", {}).get("eve", {}).get("event_type", ""))


def is_dns_event(source: dict) -> bool:
    dataset = source.get("event", {}).get("dataset")
    return dataset == "zeek.dns" or (dataset == "suricata.eve" and event_type(source) == "dns")


def selected_for(name: str, source: dict) -> bool:
    ips = doc_ips(source)
    if not ips:  # sensor housekeeping (suricata stats, ...): every sensor has its own
        return True
    c2 = any(in_net(i, C2_NET) for i in ips)
    if name == "sonda01":
        return WORKSTATION in ips or c2
    if name == "sonda02":
        return bool(ips & DMZ) and WORKSTATION not in ips and not c2
    if name == "sonda03":
        if ips & SCANNERS or c2 or "10.10.1.50" in ips or "tunnel" in json.dumps(source):
            return False
        if "10.10.1.25" in ips:  # inbound web traffic to the (remapped) web server
            return True
        if WORKSTATION in ips:
            if any(in_net(i, WEB_NET) for i in ips):  # browsing
                return True
            return is_dns_event(source)  # benign lookups, not the flows that carry the tunnel
        return False
    raise SystemExit(f"unknown sensor {name!r} (known: {', '.join(OBSERVERS)})")


def community_id(src: str, dst: str, sport: int, dport: int, proto: int) -> str:
    """Community ID v1 (seed 0), as Zeek and Suricata compute it for TCP/UDP."""
    a = (socket.inet_aton(src), sport)
    b = (socket.inet_aton(dst), dport)
    if a > b:
        a, b = b, a
    data = struct.pack("!H", 0) + a[0] + b[0] + struct.pack("!BBHH", proto, 0, a[1], b[1])
    return "1:" + base64.b64encode(hashlib.sha1(data).digest()).decode()


def _rewrite(value: object, mapping: dict[str, str]) -> object:
    if isinstance(value, str):
        if value in mapping:
            return mapping[value]
        if "." in value and len(value) > 15:  # embedded addresses, e.g. event.original
            return IPV4.sub(lambda m: mapping.get(m.group(0), m.group(0)), value)
        return value
    if isinstance(value, list):
        return [_rewrite(v, mapping) for v in value]
    if isinstance(value, dict):
        return {k: _rewrite(v, mapping) for k, v in value.items()}
    return value


def remap_addresses(source: dict, mapping: dict[str, str]) -> dict:
    out = _rewrite(source, mapping)
    assert isinstance(out, dict)
    net = out.get("network", {})
    transport = {"tcp": 6, "udp": 17}.get(str(net.get("transport", "")))
    src, dst = out.get("source", {}), out.get("destination", {})
    if transport and src.get("ip") and dst.get("ip") and "port" in src and "port" in dst:
        cid = community_id(src["ip"], dst["ip"], int(src["port"]), int(dst["port"]), transport)
        if "community_id" in net:
            net["community_id"] = cid
        eve = out.get("suricata", {}).get("eve", {})
        if "community_id" in eve:
            eve["community_id"] = cid
    return out


def for_sensor(name: str, source: dict) -> dict:
    out = remap_addresses(source, BRANCH_REMAP) if name == "sonda03" else dict(source)
    observer = dict(out.get("observer", {}))
    observer["name"] = OBSERVERS[name]
    if "hostname" in observer:
        observer["hostname"] = OBSERVERS[name]
    out["observer"] = observer
    return out


class Es:
    def __init__(self, url: str, password: str) -> None:
        self.url = url.rstrip("/")
        token = base64.b64encode(f"elastic:{password}".encode()).decode()
        self.headers = {"Authorization": f"Basic {token}", "Content-Type": "application/json"}

    def call(self, method: str, path: str, body: object = None, raw: str | None = None) -> dict:
        data = (
            raw.encode()
            if raw is not None
            else (None if body is None else json.dumps(body).encode())
        )
        request = urllib.request.Request(
            self.url + path, method=method, data=data, headers=self.headers
        )
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                return json.load(response)
        except urllib.error.HTTPError as exc:
            raise SystemExit(
                f"{method} {path}: HTTP {exc.code} {exc.read().decode()[:400]}"
            ) from exc


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", default="sonda01", choices=sorted(OBSERVERS))
    ap.add_argument("--dry-run", action="store_true", help="only count what would be copied")
    ap.add_argument("--main", default="http://127.0.0.1:9200")
    ap.add_argument("--sensor", default="http://127.0.0.1:9201")
    ap.add_argument(
        "--password", default=os.environ.get("LAB_ELASTIC_PASSWORD", "ogar-lab-elastic")
    )
    ap.add_argument("--source", default="filebeat-*")
    ap.add_argument("--max-docs", type=int, default=10_000)
    args = ap.parse_args()
    main_es, sensor = Es(args.main, args.password), Es(args.sensor, args.password)

    template = main_es.call("GET", f"/_index_template/{DATASTREAM}")["index_templates"][0]
    body = template["index_template"]
    for key in ("created_date_millis", "modified_date_millis"):
        body.pop(key, None)

    if not args.dry_run:
        sensor.call("PUT", f"/_index_template/{DATASTREAM}", body)
        # rebuild from scratch: the sensor only holds lab copies, and a re-run must converge on the
        # same documents even when the selection rules changed since the last run
        if sensor.call("GET", f"/_data_stream/{DATASTREAM}*")["data_streams"]:
            sensor.call("DELETE", f"/_data_stream/{DATASTREAM}")

    counts: dict[str, int] = {}
    copied = seen = 0
    page = main_es.call(
        "POST",
        f"/{args.source}/_search?scroll=2m",
        {"size": 1000, "sort": ["_doc"], "query": {"exists": {"field": "event.dataset"}}},
    )
    while page["hits"]["hits"] and seen < args.max_docs:
        lines = []
        for hit in page["hits"]["hits"]:
            seen += 1
            if not selected_for(args.name, hit["_source"]):
                continue
            doc = for_sensor(args.name, hit["_source"])
            dataset = doc["event"]["dataset"]
            counts[dataset] = counts.get(dataset, 0) + 1
            lines.append(json.dumps({"create": {"_index": DATASTREAM, "_id": hit["_id"]}}))
            lines.append(json.dumps(doc))
        if lines and not args.dry_run:
            result = sensor.call("POST", "/_bulk", raw="\n".join(lines) + "\n")
            for item in result["items"]:
                if item["create"]["status"] != 201:
                    raise SystemExit(f"bulk item failed: {item}")
        copied += len(lines) // 2
        page = main_es.call(
            "POST", "/_search/scroll", {"scroll": "2m", "scroll_id": page["_scroll_id"]}
        )
    main_es.call("DELETE", "/_search/scroll", {"scroll_id": page["_scroll_id"]})
    per_dataset = ", ".join(f"{k}={v}" for k, v in sorted(counts.items()))
    if args.dry_run:
        print(f"{args.name}: would copy {copied} of {seen} documents ({per_dataset})")
        return
    sensor.call("POST", f"/{DATASTREAM}/_refresh")
    count = sensor.call("GET", f"/{DATASTREAM}/_count")["count"]
    print(f"{args.name}: copied {copied} of {seen} documents ({per_dataset}); sensor holds {count}")


if __name__ == "__main__":
    main()
