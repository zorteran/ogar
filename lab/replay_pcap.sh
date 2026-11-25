#!/usr/bin/env bash
# Replay one PCAP through Zeek, Suricata and (optionally) Arkime in the lab.
# The file must live in lab/pcap/. Filebeat picks the logs up and ships them to Elasticsearch.
#
#   lab/replay_pcap.sh lab/pcap/sample.pcap [--arkime]
set -euo pipefail

cd "$(dirname "$0")/.."
PCAP="${1:?usage: lab/replay_pcap.sh lab/pcap/<file>.pcap [--arkime]}"
NAME="$(basename "$PCAP")"
[[ -f "lab/pcap/$NAME" ]] || { echo "PCAP must be in lab/pcap/: $PCAP" >&2; exit 1; }
COMPOSE=(docker compose -f docker-compose.lab.yml)

mkdir -p lab/data/zeek lab/data/suricata lab/data/arkime-pcap

echo "== Zeek"
"${COMPOSE[@]}" run --rm -T zeek \
  zeek -C -r "/pcap/$NAME" LogAscii::use_json=T policy/protocols/conn/community-id-logging

echo "== Suricata"
"${COMPOSE[@]}" run --rm -T suricata \
  -r "/pcap/$NAME" -l /lab-data/suricata -k none \
  -S /etc/suricata/rules/local.rules \
  --set outputs.1.eve-log.community-id=true

if [[ "${2:-}" == "--arkime" ]]; then
  echo "== Arkime"
  # the image ships without config.ini; everything it needs comes from ARKIME__* env vars
  "${COMPOSE[@]}" --profile arkime run --rm -T arkime \
    /opt/arkime/bin/docker.sh capture \
    --init "http://elastic:${LAB_ELASTIC_PASSWORD:-ogar-lab-elastic}@elasticsearch:9200" \
    -- --insecure -r "/pcap/$NAME" --copy
fi

echo "== done; logs in lab/data/, Filebeat ships them within a few seconds"
ls -1 lab/data/zeek lab/data/suricata
