#!/usr/bin/env bash
# Create a read-only API key for OGAR in the lab cluster and print it (encoded form).
# The key can read the given index patterns and nothing else: no write, no cluster admin.
#
#   export OGAR_SIEM__ELASTIC__API_KEY="$(lab/make_api_key.sh 'filebeat-*')"
#
# Remote clusters (lab/setup_ccs.sh): list `alias:pattern` entries too, e.g.
#   lab/make_api_key.sh 'filebeat-*,logs-*,sonda01:filebeat-*'
# The lab links the clusters with the certificate-based model, where the remote authorises the
# request with the key's role as written: the key's index patterns are evaluated on the remote
# against the remote's own index names. So the script adds the index part of every
# `alias:pattern` to the key's `names` (de-duplicated). Consequence: a pattern that is requested
# for a remote is also readable locally, and the key cannot be limited to one remote alias -
# the operation scope (guard) does that. The API-key model with `remote_indices` needs TLS on the
# remote-cluster client and a restart of the main node; see lab/setup_ccs.sh.
#
# A key for ANOTHER cluster, e.g. the sensor cluster registered as a second OGAR source
# (ADR-013, lab/config.lab.yaml `sources.sonda`):
#   export OGAR_SOURCES__SONDA__SIEM__ELASTIC__API_KEY="$(lab/make_api_key.sh --url http://127.0.0.1:9201 'filebeat-*')"
set -euo pipefail
ES="${LAB_ES_URL:-http://127.0.0.1:9200}"
if [ "${1:-}" = "--url" ]; then
  ES="${2:?--url needs a cluster URL}"
  shift 2
fi
PATTERNS="${1:-filebeat-*}"
PASS="${LAB_ELASTIC_PASSWORD:-ogar-lab-elastic}"
NAMES="$(python3 -c '
import json, sys
names = []
for entry in sys.argv[1].split(","):
    entry = entry.strip()
    index = entry.split(":", 1)[1] if ":" in entry else entry  # alias:pattern -> pattern
    if entry and index not in names:
        names.append(index)
print(json.dumps(names))' "$PATTERNS")"
curl -sf -u "elastic:$PASS" -H 'Content-Type: application/json' -X POST "$ES/_security/api_key" -d "{
  \"name\": \"ogar-readonly-$(date +%s)\",
  \"role_descriptors\": {
    \"ogar_read\": {
      \"cluster\": [],
      \"indices\": [{\"names\": $NAMES, \"privileges\": [\"read\", \"view_index_metadata\"]}],
      \"applications\": [{\"application\": \"kibana-.kibana\", \"privileges\": [\"feature_siemV3.read\", \"feature_siem.read\"], \"resources\": [\"*\"]}]
    }
  }
}" | python3 -c 'import json,sys; print(json.load(sys.stdin)["encoded"])'
