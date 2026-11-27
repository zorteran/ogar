#!/usr/bin/env bash
# Scale check for discovery and prompts: register N extra remote-cluster aliases on the main
# lab cluster, all pointing at ONE sensor (sonda03-es). The data behind every alias is the
# same; what this exercises is the number of remote clusters, not the amount of data.
#
#   lab/scale_remotes.sh 30        register skala01..skala30
#   lab/scale_remotes.sh --remove  remove every skalaNN alias
#
# Needs the sensors of lab/setup_ccs.sh running. Changes only persistent cluster settings
# (cluster.remote.skalaNN.*) on the main lab cluster; --remove undoes all of it.
set -euo pipefail

ES="${LAB_ES_URL:-http://127.0.0.1:9200}"
PASS="${LAB_ELASTIC_PASSWORD:-ogar-lab-elastic}"
TARGET="${LAB_SCALE_TARGET:-sonda03-es}"
curl_es() { curl -sf -u "elastic:$PASS" -H 'Content-Type: application/json' "$@"; }

existing() {
  curl_es "$ES/_remote/info" | python3 -c "
import json, sys
print(' '.join(sorted(a for a in json.load(sys.stdin) if a.startswith('skala'))))"
}

if [[ "${1:-}" == "--remove" ]]; then
  for alias in $(existing); do
    curl_es -X PUT "$ES/_cluster/settings" -d "{\"persistent\": {
      \"cluster.remote.$alias.mode\": null, \"cluster.remote.$alias.proxy_address\": null,
      \"cluster.remote.$alias.skip_unavailable\": null}}" >/dev/null
  done
  echo "removed: nothing left -> [$(existing)]"
  exit 0
fi

count="${1:?usage: lab/scale_remotes.sh N | --remove}"
for i in $(seq -w 1 "$count"); do
  alias="skala$(printf '%02d' "$((10#$i))")"
  curl_es -X PUT "$ES/_cluster/settings" -d "{\"persistent\": {\"cluster.remote.$alias\": {
    \"mode\": \"proxy\", \"proxy_address\": \"$TARGET:9300\", \"skip_unavailable\": true}}}" >/dev/null
done
# connections are opened lazily: touch every alias once
curl_es "$ES/_resolve/cluster/skala*:*?timeout=20s" >/dev/null 2>&1 || true
connected=$(curl_es "$ES/_remote/info" | python3 -c "
import json, sys
info = json.load(sys.stdin)
print(sum(1 for a, v in info.items() if a.startswith('skala') and v.get('connected')))")
echo "registered $count aliases -> $TARGET; connected: $connected"
