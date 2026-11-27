#!/usr/bin/env bash
# Lab: a data-less querying cluster on a BASIC licence (compose profile ccs-basic), 127.0.0.1:9210.
#
#   lab/setup_ccs_basic.sh           start it, wait for health, register sonda02 and sonda03 as its
#                                    remote clusters (idempotent), print the remote status
#   lab/setup_ccs_basic.sh --status  remote clusters as this cluster sees them, and its licence type
#   lab/setup_ccs_basic.sh --down    stop and remove only this container (its volume is kept; other
#                                    containers are not touched)
#
# Purpose: ES|QL across clusters needs Enterprise/trial on the QUERYING cluster; this one stays
# basic so the lab can test that case. Same transport trust model as lab/setup_ccs.sh (proxy mode,
# no TLS on transport): the sensors need no change and no restart. Never starts a trial/basic
# licence call; the licence is whatever the container generated (basic).
set -euo pipefail
cd "$(dirname "$0")/.."

ES="${LAB_ES_BASIC_URL:-http://127.0.0.1:9210}"
PASS="${LAB_ELASTIC_PASSWORD:-ogar-lab-elastic}"
SENSORS=(sonda02 sonda03)
COMPOSE=(docker compose -f docker-compose.lab.yml --profile ccs-basic)

curl_es() { curl -sf -u "elastic:$PASS" -H 'Content-Type: application/json' "$@"; }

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
  curl_es "$ES/_resolve/cluster/$1:*?timeout=5s" >/dev/null 2>&1 || true
  curl_es "$ES/_remote/info" | python3 -c "import json,sys; sys.exit(0 if json.load(sys.stdin).get('$1',{}).get('connected') else 1)"
}

show_status() {
  echo "licence type: $(curl_es "$ES/_license" | python3 -c 'import json,sys; print(json.load(sys.stdin)["license"]["type"])')"
  curl_es "$ES/_remote/info" | python3 -m json.tool
}

case "${1:-}" in
  --down)
    "${COMPOSE[@]}" stop centrala-basic-es
    "${COMPOSE[@]}" rm -f centrala-basic-es
    echo "centrala-basic-es removed (volume centralabasicdata kept; docker volume rm ogar-lab_centralabasicdata to drop it)"
    exit 0 ;;
  --status) show_status; exit 0 ;;
  "") ;;
  *) echo "usage: $0 [--status|--down]" >&2; exit 2 ;;
esac

"${COMPOSE[@]}" up -d centrala-basic-es
wait_for "centrala-basic-es" curl_es "$ES/_cluster/health"
for name in "${SENSORS[@]}"; do
  curl_es -X PUT "$ES/_cluster/settings" -d "{\"persistent\": {\"cluster.remote.$name\": {
    \"mode\": \"proxy\", \"proxy_address\": \"$name-es:9300\", \"skip_unavailable\": true}}}" >/dev/null
done
for name in "${SENSORS[@]}"; do
  wait_for "remote cluster $name to connect" remote_connected "$name"
done
show_status
