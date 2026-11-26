#!/usr/bin/env python3
"""Copy a slice of the main lab cluster's filebeat data into the sensor cluster (lab only).

Reads from the MAIN cluster (never modifies it) and writes into the SENSOR cluster's
``filebeat-*`` data stream, after copying the data stream's index template so the mapping is the
same. Stdlib only. Used by lab/setup_ccs.sh; safe to run again (documents keep their ids and are
created with op_type=create, so a second run adds nothing).

Usage: ccs_copy.py [--main http://127.0.0.1:9200] [--sensor http://127.0.0.1:9201]
                   [--password ...] [--source 'filebeat-*'] [--max-docs 10000]
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import urllib.error
import urllib.request

DATASTREAM = "filebeat-9.3.0"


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
    sensor.call("PUT", f"/_index_template/{DATASTREAM}", body)

    copied = skipped = 0
    page = main_es.call(
        "POST",
        f"/{args.source}/_search?scroll=2m",
        {"size": 1000, "sort": ["_doc"], "query": {"exists": {"field": "event.dataset"}}},
    )
    while page["hits"]["hits"] and copied + skipped < args.max_docs:
        lines = []
        for hit in page["hits"]["hits"]:
            lines.append(json.dumps({"create": {"_index": DATASTREAM, "_id": hit["_id"]}}))
            lines.append(json.dumps(hit["_source"]))
        result = sensor.call("POST", "/_bulk", raw="\n".join(lines) + "\n")
        for item in result["items"]:
            status = item["create"]["status"]
            if status == 201:
                copied += 1
            elif status == 409:
                skipped += 1
            else:
                raise SystemExit(f"bulk item failed: {item}")
        page = main_es.call(
            "POST", "/_search/scroll", {"scroll": "2m", "scroll_id": page["_scroll_id"]}
        )
    main_es.call("DELETE", "/_search/scroll", {"scroll_id": page["_scroll_id"]})
    sensor.call("POST", f"/{DATASTREAM}/_refresh")
    count = sensor.call("GET", f"/{DATASTREAM}/_count")["count"]
    print(f"copied {copied} documents ({skipped} already present); sensor holds {count}")


if __name__ == "__main__":
    main()
