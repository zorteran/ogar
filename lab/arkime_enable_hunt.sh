#!/usr/bin/env bash
# Lab only: give the Arkime lab user the packet-search (Hunt) permission.
# `docker.sh --add-admin` creates the user without it, so `ogar action packet-hunt` would get 403.
set -euo pipefail
PASS="${LAB_ELASTIC_PASSWORD:-ogar-lab-elastic}"
curl -sf -u "elastic:$PASS" -H 'Content-Type: application/json' \
  -X POST 'http://127.0.0.1:9200/arkime_users/_update/admin?refresh=true' \
  -d '{"doc": {"packetSearch": true}}' >/dev/null
echo "arkime lab user 'admin': packetSearch enabled"
