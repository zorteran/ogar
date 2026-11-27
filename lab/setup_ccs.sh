#!/usr/bin/env bash
# Lab: a remote cluster ("network sensor") for cross-cluster search (CCS), ADR-013.
#
#   lab/setup_ccs.sh                       start all three sensor ES instances, register them as remote
#                                          clusters sonda01..sonda03, copy a different segment into each
#                                          (idempotent: every run rebuilds the sensors' data identically)
#   lab/setup_ccs.sh --stop-sensor [NAME]  stop one sensor container (default sonda01), for
#                                          incomplete-result tests
#   lab/setup_ccs.sh --start-sensor [NAME] start it again, wait until the main cluster reconnects
#   lab/setup_ccs.sh --status              all remote clusters as the main cluster sees them
#
# Three sensors, three network segments, DIFFERENT data (lab/ccs_copy.py splits main's filebeat-*
# deterministically; observer.name is sonda-lab-01/02/03). Documents per dataset, measured:
#
#   sensor    segment                            scenarios visible there (only there)
#   sonda01   workstations 10.10.1.0/24 +        HTTP beacon 10.10.1.23 -> 203.0.113.7:80, DNS tunnelling
#             resolver + C2 range 203.0.113/24   (t.example-tunnel.test), emulation traffic
#   sonda02   DMZ: 10.10.1.25 web, 10.10.1.50    inbound port probes from 192.0.2.211/.233, admin SSH from
#             srv-02, peers in 192.0.2.0/24      192.0.2.200, ordinary inbound HTTP/HTTPS
#   sonda03   branch office 10.10.3.0/24         benign only: browsing, benign DNS (example.test), inbound
#             (remapped copy of benign traffic)  web traffic; no beacon, tunnel, probes or SSH
#
#   dataset           sonda01  sonda02  sonda03
#   suricata.eve         2754       76      413
#   zeek.connection       481       27       43
#   zeek.dns              321        1       81
#   zeek.files            232        6       41
#   zeek.http             232        6       41
#   zeek.ssl                0       14       14
#   zeek.weird              0        1        0
#   TOTAL                4020      131      633
#   (the main cluster keeps all 4142 documents. The single address-less zeek.dns document on
#   sonda02 is a sensor housekeeping record that every sensor gets; sonda03's addresses and
#   Community IDs are the remapped ones, everything else keeps its original values.)
#
# This is LAB ADMINISTRATION with the lab's `elastic` superuser, not OGAR. It never restarts the
# main Elasticsearch, never deletes or changes documents on it (it only reads `filebeat-*`), and
# only adds persistent cluster settings (cluster.remote.sonda01..03.*) to the main cluster.
#
# Security model (ES 9.3, two security-enabled containers, plain HTTP, no TLS on the transport):
#   * certificate-based trust, proxy mode, main -> <sensor service>:9300 (sonda-es, sonda02-es, sonda03-es). The remote authorises a
#     cross-cluster request as the same user and roles as on the main cluster, so the OGAR key's
#     index patterns (e.g. filebeat-*) must also be covered on the sensor (see make_api_key.sh).
#   * The API-key model (cross-cluster API keys, `remote_indices`, port 9443) was NOT used: it
#     needs TLS on the remote-cluster client (`xpack.security.remote_cluster_client.ssl.*`), a
#     static setting that requires restarting the main node, which this lab must not do.
#   * skip_unavailable=true on the remote, like a production CCS setup: an unreachable sensor is
#     skipped (and reported by Elasticsearch), the rest of the answer still comes back.
#   * ES|QL cross-cluster queries need an ENTERPRISE (or trial) license on the main cluster. The
#     lab runs a basic license: ES|QL against sonda01:* fails with "A valid Enterprise license is
#     required". _search, EQL, field_caps, discovery and _resolve/* work under basic.
#     Starting a 30-day trial (POST _license/start_trial?acknowledge=true) is a licence decision
#     for the lab owner; this script does not do it.
set -euo pipefail
cd "$(dirname "$0")/.."

ES="${LAB_ES_URL:-http://127.0.0.1:9200}"
PASS="${LAB_ELASTIC_PASSWORD:-ogar-lab-elastic}"
SENSORS=(sonda01 sonda02 sonda03)
COMPOSE=(docker compose -f docker-compose.lab.yml --profile ccs)

curl_es() { curl -sf -u "elastic:$PASS" -H 'Content-Type: application/json' "$@"; }

# sensor alias -> compose service / host port on the laptop (the main cluster uses <service>:9300)
sensor_service() {
  case "$1" in
    sonda01) echo sonda-es ;;
    sonda02) echo sonda02-es ;;
    sonda03) echo sonda03-es ;;
    *) echo "unknown sensor '$1' (known: ${SENSORS[*]})" >&2; return 1 ;;
  esac
}
sensor_url() {
  case "$1" in
    sonda01) echo "${LAB_SENSOR_ES_URL:-http://127.0.0.1:9201}" ;;
    sonda02) echo "${LAB_SENSOR02_ES_URL:-http://127.0.0.1:9202}" ;;
    sonda03) echo "${LAB_SENSOR03_ES_URL:-http://127.0.0.1:9203}" ;;
  esac
}

wait_for() { # <description> <command...>
  local what="$1"; shift
  for _ in $(seq 60); do
    if "$@" >/dev/null 2>&1; then return 0; fi
    sleep 2
  done
  echo "timed out waiting for $what" >&2
  return 1
}

remote_connected() { # <alias>
  # a request makes the main cluster retry the connection instead of waiting for its own timer
  curl_es "$ES/_resolve/cluster/$1:*?timeout=5s" >/dev/null 2>&1 || true
  curl_es "$ES/_remote/info" | python3 -c "import json,sys; sys.exit(0 if json.load(sys.stdin).get('$1',{}).get('connected') else 1)"
}

register_remote() { # <alias> <service>
  curl_es -X PUT "$ES/_cluster/settings" -d "{\"persistent\": {\"cluster.remote.$1\": {
    \"mode\": \"proxy\", \"proxy_address\": \"$2:9300\", \"skip_unavailable\": true}}}" >/dev/null
}

show_status() { curl_es "$ES/_remote/info" | python3 -m json.tool; }

# datasets per sensor, measured on each sensor itself
print_table() {
  python3 - "$PASS" "$(sensor_url sonda01)" "$(sensor_url sonda02)" "$(sensor_url sonda03)" <<'PY'
import base64, json, sys, urllib.request
password, urls = sys.argv[1], sys.argv[2:]
auth = "Basic " + base64.b64encode(f"elastic:{password}".encode()).decode()
rows: dict[str, list[int]] = {}
for i, url in enumerate(urls):
    req = urllib.request.Request(
        url + "/filebeat-*/_search?size=0&track_total_hits=true",
        data=json.dumps({"aggs": {"d": {"terms": {"field": "event.dataset", "size": 50}}}}).encode(),
        headers={"Authorization": auth, "Content-Type": "application/json"},
    )
    reply = json.load(urllib.request.urlopen(req))
    for b in reply["aggregations"]["d"]["buckets"]:
        rows.setdefault(b["key"], [0] * len(urls))[i] = b["doc_count"]
    rows.setdefault("TOTAL", [0] * len(urls))[i] = reply["hits"]["total"]["value"]
print(f"  {'dataset':<17} {'sonda01':>8} {'sonda02':>8} {'sonda03':>8}")
for key in sorted(rows, key=lambda k: (k == "TOTAL", k)):
    print(f"  {key:<17} " + " ".join(f"{n:>8}" for n in rows[key]))
PY
}

case "${1:-}" in
  --stop-sensor)
    name="${2:-sonda01}"; svc="$(sensor_service "$name")"
    "${COMPOSE[@]}" stop "$svc"
    echo "sensor $name stopped; the main cluster will report it as disconnected within seconds"
    exit 0 ;;
  --start-sensor)
    name="${2:-sonda01}"; svc="$(sensor_service "$name")"
    "${COMPOSE[@]}" start "$svc"
    wait_for "sensor Elasticsearch" curl_es "$(sensor_url "$name")/_cluster/health"
    # after a container restart the proxy connection can stay down for minutes: re-register
    curl_es -X PUT "$ES/_cluster/settings" -d "{\"persistent\": {
      \"cluster.remote.$name.mode\": null, \"cluster.remote.$name.proxy_address\": null,
      \"cluster.remote.$name.skip_unavailable\": null}}" >/dev/null
    register_remote "$name" "$svc"
    wait_for "remote cluster $name to reconnect" remote_connected "$name"
    show_status
    exit 0 ;;
  --status)
    show_status
    exit 0 ;;
  "") ;;
  *) echo "usage: $0 [--stop-sensor [NAME]|--start-sensor [NAME]|--status]" >&2; exit 2 ;;
esac

for name in "${SENSORS[@]}"; do
  svc="$(sensor_service "$name")"
  "${COMPOSE[@]}" up -d "$svc"
done
for name in "${SENSORS[@]}"; do
  wait_for "sensor Elasticsearch $name" curl_es "$(sensor_url "$name")/_cluster/health"
  register_remote "$name" "$(sensor_service "$name")"
done
for name in "${SENSORS[@]}"; do
  wait_for "remote cluster $name to connect" remote_connected "$name"
done
echo "remote clusters registered on the main cluster:"
show_status

for name in "${SENSORS[@]}"; do
  python3 lab/ccs_copy.py --name "$name" --main "$ES" --sensor "$(sensor_url "$name")" --password "$PASS"
done

echo
echo "documents per dataset on each sensor (see the table at the top of this script):"
print_table

cat <<MSG

Next:
  export OGAR_CONFIG=lab/config.lab.yaml
  export OGAR_SIEM__ELASTIC__API_KEY="\$(lab/make_api_key.sh 'filebeat-*,logs-*,sonda01:filebeat-*,sonda02:filebeat-*,sonda03:filebeat-*')"
  uv run ogar operation create ... -i 'filebeat-*' -i 'sonda01:filebeat-*' -i 'sonda02:filebeat-*' -i 'sonda03:filebeat-*'
MSG
