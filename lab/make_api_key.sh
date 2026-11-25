#!/usr/bin/env bash
# Create a read-only API key for OGAR in the lab cluster and print it (encoded form).
# The key can read the given index patterns and nothing else: no write, no cluster admin.
#
#   export OGAR_SIEM__ELASTIC__API_KEY="$(lab/make_api_key.sh 'filebeat-*')"
set -euo pipefail
PATTERNS="${1:-filebeat-*}"
ES="${LAB_ES_URL:-http://127.0.0.1:9200}"
PASS="${LAB_ELASTIC_PASSWORD:-ogar-lab-elastic}"
NAMES="$(python3 -c 'import json,sys; print(json.dumps(sys.argv[1].split(",")))' "$PATTERNS")"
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
