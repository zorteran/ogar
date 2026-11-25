#!/usr/bin/env bash
# The ONLY place OGAR touches the internet. Run on a connected machine, carry the resulting
# archive into the isolated network. Nothing at runtime downloads anything.
#
#   scripts/fetch_offline_bundle.sh [--no-images]
#
# Produces offline-bundle/ and ogar-offline-bundle-<date>.tar:
#   attack/enterprise-attack.json   MITRE ATT&CK STIX bundle (pinned version)
#   wheels/                         Python wheelhouse for `pip install --no-index`
#   images/*.tar                    container images (docker load -i)
#   SHA256SUMS                      checksums of everything above
set -euo pipefail
cd "$(dirname "$0")/.."

ATTACK_VERSION="${ATTACK_VERSION:-20.1}"
ELASTIC_VERSION="${ELASTIC_VERSION:-9.3.0}"
OUT=offline-bundle
IMAGES=(
  "pgvector/pgvector:pg16"
  "python:3.12-slim"
  "docker.elastic.co/elasticsearch/elasticsearch:${ELASTIC_VERSION}"
  "docker.elastic.co/kibana/kibana:${ELASTIC_VERSION}"
  "docker.elastic.co/beats/filebeat:${ELASTIC_VERSION}"
  "zeek/zeek:lts"
  "jasonish/suricata:latest"
  "ghcr.io/arkime/arkime/arkime:v5-latest"
)

mkdir -p "$OUT/attack" "$OUT/wheels" "$OUT/images"

echo "== ATT&CK STIX v${ATTACK_VERSION}"
curl -fL --retry 3 -o "$OUT/attack/enterprise-attack.json" \
  "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-${ATTACK_VERSION}.json"
python3 -c 'import json,sys; b=json.load(open(sys.argv[1])); assert b["type"]=="bundle"; print(len(b["objects"]), "STIX objects")' \
  "$OUT/attack/enterprise-attack.json"

echo "== Python wheelhouse (linux, cp312)"
uv export --no-dev --no-emit-project --format requirements-txt -o "$OUT/requirements.txt" >/dev/null
uv run --with pip python -m pip download -q -r "$OUT/requirements.txt" -d "$OUT/wheels" \
  --only-binary=:all: --python-version 3.12 --implementation cp \
  --platform manylinux2014_x86_64 --platform manylinux_2_28_x86_64
uv run --with pip python -m pip download -q hatchling -d "$OUT/wheels" --only-binary=:all:

if [[ "${1:-}" != "--no-images" ]]; then
  echo "== container images"
  for image in "${IMAGES[@]}"; do
    docker pull -q "$image"
    docker save -o "$OUT/images/$(echo "$image" | tr '/:' '__').tar" "$image"
  done
fi

echo "== checksums"
(cd "$OUT" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 shasum -a 256 > SHA256SUMS)
ARCHIVE="ogar-offline-bundle-$(date +%Y%m%d).tar"
tar -cf "$ARCHIVE" "$OUT"
echo "done: $ARCHIVE ($(du -h "$ARCHIVE" | cut -f1))"
