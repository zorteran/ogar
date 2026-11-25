#!/usr/bin/env bash
# Stage 0 demo: the Definition of Done, run against the lab.
#
# Prerequisites:
#   docker compose up -d postgres
#   docker compose -f docker-compose.lab.yml up -d
#   python3 lab/gen_sample_pcap.py lab/pcap/sample.pcap     (or put your own PCAP there)
set -euo pipefail
cd "$(dirname "$0")/.."

export OGAR_CONFIG="${OGAR_CONFIG:-lab/config.lab.yaml}"
OP="demo-$(date +%H%M%S)"
PCAP="${1:-lab/pcap/sample.pcap}"
step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
expect_rc() { # expect_rc <code> <cmd...>
  local want=$1; shift; set +e; "$@"; local rc=$?; set -e
  [[ $rc -eq $want ]] || { echo "FAIL: expected exit $want, got $rc" >&2; exit 1; }
}

step "1. Replay PCAP through Zeek and Suricata"
lab/replay_pcap.sh "$PCAP"
echo "waiting for Filebeat to ship the logs..."
for _ in $(seq 1 30); do
  n=$(curl -s -u "elastic:${LAB_ELASTIC_PASSWORD:-ogar-lab-elastic}" 'http://127.0.0.1:9200/filebeat-*/_count' \
      | python3 -c 'import json,sys; print(json.load(sys.stdin).get("count", 0))' 2>/dev/null || echo 0)
  [[ "${n:-0}" -gt 0 ]] && break
  python3 -c 'import time; time.sleep(2)'
done
echo "documents in filebeat-*: ${n:-0}"

step "2. Read-only API key, migrations, ATT&CK"
export OGAR_SIEM__ELASTIC__API_KEY="$(lab/make_api_key.sh 'filebeat-*')"
uv run ogar db upgrade
BUNDLE=offline-bundle/attack/enterprise-attack.json
[[ -f $BUNDLE ]] || BUNDLE=tests/fixtures/attack_mini.json
uv run ogar attack load "$BUNDLE"
uv run ogar attack check T1059.001
expect_rc 1 uv run ogar attack check T9999

step "3. Operation with a scope, discovery -> environment graph"
FROM=$(python3 -c 'import datetime as d; print((d.datetime.now(d.UTC)-d.timedelta(days=1)).isoformat())')
TO=$(python3 -c 'import datetime as d; print((d.datetime.now(d.UTC)+d.timedelta(days=1)).isoformat())')
uv run ogar operation create --name "$OP" -i 'filebeat-*' --from "$FROM" --to "$TO"
uv run ogar discover -o "$OP"

step "4. In-scope query -> summary + ledger + evidence"
uv run ogar query -o "$OP" --esql 'FROM filebeat-* | WHERE event.dataset == "zeek.connection" | STATS conns = COUNT(*) BY source.ip, destination.ip, destination.port | SORT conns DESC | LIMIT 5'

step "5. Blocked: index outside scope, window outside operation, denied command, unknown field"
expect_rc 2 uv run ogar query -o "$OP" --esql 'FROM .kibana* | LIMIT 5'
expect_rc 2 uv run ogar query -o "$OP" --from 2020-01-01T00:00:00Z --esql 'FROM filebeat-* | LIMIT 5'
expect_rc 2 uv run ogar query -o "$OP" --esql 'SHOW INFO'
expect_rc 2 uv run ogar query -o "$OP" --esql 'FROM filebeat-* | WHERE dns.question.nam == "x" | LIMIT 5'

step "6. Write attempt with the read-only key is refused by the cluster (expect 403)"
code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: ApiKey $OGAR_SIEM__ELASTIC__API_KEY" \
  -H 'Content-Type: application/json' -X POST http://127.0.0.1:9200/filebeat-demo/_doc -d '{"x":1}')
echo "HTTP $code"; [[ $code == 403 ]]

step "7. Ledger"
uv run ogar ledger list -o "$OP"

step "Stage 0 DoD: OK"
