#!/usr/bin/env bash
# Demo of stages 1-7 on the lab. Each stage is a function; run one or all:
#
#   scripts/demo_stages.sh prepare      # lab data + operation "demo-dco" (run once)
#   scripts/demo_stages.sh 1 ... 7      # the DoD of that stage
#
# Prerequisites: scripts/demo_stage0.sh has run once (lab up, DB migrated, ATT&CK loaded), and an
# OpenAI-compatible LLM endpoint is reachable:  export OGAR_LLM__BASE_URL=http://<host>:8000/v1
# Every write below goes through the approval gate; this script approves as the current user.
set -euo pipefail
cd "$(dirname "$0")/.."
export OGAR_CONFIG="${OGAR_CONFIG:-lab/config.lab.yaml}"
OP="${OGAR_DEMO_OPERATION:-demo-dco}"
STATE="var/demo-state"; mkdir -p "$STATE"
step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ogar() { uv run ogar "$@"; }
keys() {
  export OGAR_SIEM__ELASTIC__API_KEY="$(lab/make_api_key.sh 'filebeat-*,logs-*')"
  export OGAR_DETECTION__KIBANA_WRITE_API_KEY="$(lab/setup_kibana_dev.sh)"
}
approve_all() { # approve every "requested <uuid>" found in the given text
  for id in $(grep -oE "requested [0-9a-f-]{36}" <<<"$1" | cut -d' ' -f2); do ogar action approve -o "$OP" "$id"; done
}
first_finding() { # mission id -> first finding ref
  docker exec ogar-postgres-1 psql -U ogar -tAc \
    "select left(replace(id::text,'-',''),8) from graph_node where mission_id='$1' and kind='finding' order by created_at limit 1"
}
last_mission() {
  docker exec ogar-postgres-1 psql -U ogar -tAc \
    "select m.id from mission m join operation o on o.id=m.operation_id where o.name='$OP' and m.title like '$1' order by m.created_at desc limit 1"
}

prepare() {
  step "Lab data: PCAP through Zeek/Suricata/Arkime, host telemetry, emulation range"
  [[ -f lab/pcap/sample.pcap ]] || python3 lab/gen_sample_pcap.py lab/pcap/sample.pcap
  [[ -f lab/pcap/baseline.pcap ]] || python3 lab/gen_sample_pcap.py lab/pcap/baseline.pcap --baseline --seed 3
  docker compose -f docker-compose.lab.yml --profile arkime --profile emulation up -d
  lab/replay_pcap.sh lab/pcap/sample.pcap --arkime
  lab/arkime_enable_hunt.sh
  python3 lab/seed_host_events.py --span-hours 40   # continuous telemetry, or "no hits" proves nothing
  python3 lab/gen_cti_pdf.py
  keys
  step "Operation $OP: scope with allowed actions, discovery, sensors, terrain, baseline"
  ogar operation create --name "$OP" -i 'filebeat-*' -i 'logs-*' \
    --from "$(python3 -c 'import datetime as d; print((d.datetime.now(d.UTC)-d.timedelta(hours=40)).isoformat())')" \
    --to "$(python3 -c 'import datetime as d; print((d.datetime.now(d.UTC)+d.timedelta(days=3)).isoformat())')" \
    --allow-action arkime.tag_sessions --allow-action repo.commit --allow-action kibana.rule_create --allow-action emulation.run
  ogar discover -o "$OP" >/dev/null
  ogar sensor set -o "$OP" --name sonda-lab-01 --direction north-south --tls metadata --segment LAN >/dev/null
  ogar sensor list -o "$OP"
  ogar inventory import -o "$OP" lab/inventory.txt
  ogar terrain import -o "$OP" lab/terrain.csv
  ogar baseline compute -o "$OP" --label reference
}

stage1() { keys; step "Stage 1: golden hunts (2 host, 2 network, 1 without visibility)"; ogar eval -o "$OP"; }

stage2() {
  keys
  step "Stage 2: mission from a Suricata alert -> Arkime session, PCAP, process"
  ogar mission from-alert -o "$OP"
  ogar mission from-alert -o "$OP" -s "OGAR LAB beacon check-in URI" --out "$STATE/alert-mission.md"
  grep -n "Arkime\](" "$STATE/alert-mission.md" | sed -n '1,3p'
  M="$(last_mission 'Alert:%')"; echo "$M" > "$STATE/alert_mission"
  approve_all "$(ogar action tag-sessions -o "$OP" --mission "$M")"
}

stage3() {
  keys
  M="$(cat "$STATE/alert_mission")"; F="$(first_finding "$M")"
  step "Stage 3: Suricata signature (suricata -T, PCAP replay) and Elastic rule from finding $F"
  ogar detection create -o "$OP" --mission "$M" --finding "$F" --kind suricata
  ogar detection create -o "$OP" --mission "$M" --finding "$F" --kind elastic \
    --hint "Write the rule on network sensor logs only (zeek.http): GET requests to a check-in path such as /api/v1/checkin."
  ogar detection list --mission "$M"
  step "Nothing reaches Kibana or the rules repository without approval"
  for cand in $(ogar detection list --mission "$M" | cut -d' ' -f1); do
    kind="$(ogar detection list --mission "$M" | grep "^$cand" | awk '{print $2}')"
    if [[ $kind == elastic ]]; then out="$(ogar detection publish -o "$OP" --mission "$M" "$cand" --kibana-space dev)"; echo "$cand" > "$STATE/elastic_candidate"
    else out="$(ogar detection publish -o "$OP" --mission "$M" "$cand")"; fi
    echo "$out"; approve_all "$out"
  done
  git -C var/detections-repo branch --list 'ogar/*'
}

stage4() {
  keys
  step "Stage 4: CTI report (PDF) -> TTPs, Navigator layers, proposed missions, IOC sweep"
  ogar cti extract lab/cti/lab-cti-2026-01.pdf -o "$OP"
  ogar coverage show -o "$OP" --out "var/coverage/$OP" | sed -n '1,12p'
  ogar coverage missions -o "$OP" | sed -n '1,12p'
  ogar cti sweep -o "$OP"
}

stage5() {
  keys
  step "Stage 5: phases, reports, handover package, export -> import on a second instance"
  ogar operation status -o "$OP"
  for kind in sitrep final aar handover; do ogar report "$kind" -o "$OP"; done
  ogar operation export -o "$OP" --out "$STATE/$OP.tar.gz"
  docker exec ogar-postgres-1 psql -U ogar -qc "DROP DATABASE IF EXISTS ogar_home" -c "CREATE DATABASE ogar_home"
  (
    export OGAR_DATABASE__URL=postgresql+asyncpg://ogar:ogar@127.0.0.1:5432/ogar_home OGAR_EVIDENCE__ROOT="$STATE/evidence-home"
    rm -rf "$STATE/evidence-home"
    ogar db upgrade
    ogar attack load "$([[ -f offline-bundle/attack/enterprise-attack.json ]] && echo offline-bundle/attack/enterprise-attack.json || echo tests/fixtures/attack_mini.json)" >/dev/null
    ogar operation import "$STATE/$OP.tar.gz"
  )
  echo "the two 'digest' lines above must be identical"
}

stage6() {
  keys
  M="$(cat "$STATE/alert_mission")"; C="$(cat "$STATE/elastic_candidate")"
  step "Stage 6: emulate the beacon on the allow-listed lab host and verify the rule"
  ogar emulation tests
  out="$(ogar emulation request -o "$OP" --mission "$M" "$C" --test T1071.001 --host lab-victim --arg count=6 --arg interval=2)"
  echo "$out"; approve_all "$out"
  python3 -c 'import time; time.sleep(20)'   # Filebeat ships the replayed capture
  ogar emulation verify -o "$OP" "$(grep -oE "requested [0-9a-f-]{36}" <<<"$out" | cut -d' ' -f2)"
  ogar detection review -o "$OP"
}

stage7() {
  keys
  M="$(cat "$STATE/alert_mission")"
  step "Stage 7: hunt memory, re-run with diff, MCP tools, second SIEM contract"
  ogar memory recall "beacon check-in HTTP C2" -k 3
  ogar mission rerun -o "$OP" --mission "$M" \
    --from "$(python3 -c 'import datetime as d; print((d.datetime.now(d.UTC)-d.timedelta(hours=2)).isoformat())')" \
    --to "$(python3 -c 'import datetime as d; print(d.datetime.now(d.UTC).isoformat())')"
  uv run python -c "
import asyncio
from ogar.config import load_settings
from ogar.mcpserver.server import build_server
print('MCP tools:', [t.name for t in asyncio.run(build_server(load_settings()).list_tools())])"
  uv run pytest -m integration tests/contract/test_siem_contract.py -q
}

case "${1:-}" in
  prepare) prepare ;;
  [1-7]) "stage$1" ;;
  *) sed -n '2,10p' "$0"; exit 1 ;;
esac
