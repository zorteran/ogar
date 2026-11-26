#!/usr/bin/env bash
# Lab: a remote cluster ("network sensor") for cross-cluster search (CCS), ADR-013.
#
#   lab/setup_ccs.sh                 start the sensor ES, register it as remote `sonda01`, copy data
#   lab/setup_ccs.sh --stop-sensor   stop the sensor container (incomplete-result tests)
#   lab/setup_ccs.sh --start-sensor  start it again and wait until the main cluster reconnects
#   lab/setup_ccs.sh --status        remote-cluster state as the main cluster sees it
#
# This is LAB ADMINISTRATION with the lab's `elastic` superuser, not OGAR. It never restarts the
# main Elasticsearch, never deletes or changes documents on it (it only reads `filebeat-*`), and
# only adds one persistent cluster setting (cluster.remote.sonda01.*) to the main cluster.
#
# Security model (ES 9.3, two security-enabled containers, plain HTTP, no TLS on the transport):
#   * certificate-based trust, proxy mode, main -> sonda-es:9300. The remote authorises a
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
SENSOR_ES="${LAB_SENSOR_ES_URL:-http://127.0.0.1:9201}"
PASS="${LAB_ELASTIC_PASSWORD:-ogar-lab-elastic}"
ALIAS="${LAB_SENSOR_ALIAS:-sonda01}"
COMPOSE=(docker compose -f docker-compose.lab.yml --profile ccs)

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

remote_connected() {
  # a request makes the main cluster retry the connection instead of waiting for its own timer
  curl_es "$ES/_resolve/cluster/$ALIAS:*?timeout=5s" >/dev/null 2>&1 || true
  curl_es "$ES/_remote/info" | python3 -c "import json,sys; sys.exit(0 if json.load(sys.stdin).get('$ALIAS',{}).get('connected') else 1)"
}

show_status() { curl_es "$ES/_remote/info" | python3 -m json.tool; }

case "${1:-}" in
  --stop-sensor)
    "${COMPOSE[@]}" stop sonda-es
    echo "sensor stopped; the main cluster will report $ALIAS as disconnected within seconds"
    exit 0 ;;
  --start-sensor)
    "${COMPOSE[@]}" start sonda-es
    wait_for "sensor Elasticsearch" curl_es "$SENSOR_ES/_cluster/health"
    # after a container restart the proxy connection can stay down for minutes: re-register
    curl_es -X PUT "$ES/_cluster/settings" -d "{\"persistent\": {
      \"cluster.remote.$ALIAS.mode\": null, \"cluster.remote.$ALIAS.proxy_address\": null,
      \"cluster.remote.$ALIAS.skip_unavailable\": null}}" >/dev/null
    curl_es -X PUT "$ES/_cluster/settings" -d "{\"persistent\": {\"cluster.remote.$ALIAS\": {
      \"mode\": \"proxy\", \"proxy_address\": \"sonda-es:9300\", \"skip_unavailable\": true}}}" >/dev/null
    wait_for "remote cluster $ALIAS to reconnect" remote_connected
    show_status
    exit 0 ;;
  --status)
    show_status
    exit 0 ;;
  "") ;;
  *) echo "usage: $0 [--stop-sensor|--start-sensor|--status]" >&2; exit 2 ;;
esac

"${COMPOSE[@]}" up -d sonda-es
wait_for "sensor Elasticsearch" curl_es "$SENSOR_ES/_cluster/health"

curl_es -X PUT "$ES/_cluster/settings" -d "{
  \"persistent\": {\"cluster.remote.$ALIAS\": {
    \"mode\": \"proxy\", \"proxy_address\": \"sonda-es:9300\", \"skip_unavailable\": true}}
}" >/dev/null
wait_for "remote cluster $ALIAS to connect" remote_connected
echo "remote cluster $ALIAS registered on the main cluster:"
show_status

python3 lab/ccs_copy.py --main "$ES" --sensor "$SENSOR_ES" --password "$PASS"

cat <<MSG

Next:
  export OGAR_CONFIG=lab/config.lab.yaml
  export OGAR_SIEM__ELASTIC__API_KEY="\$(lab/make_api_key.sh 'filebeat-*,logs-*,$ALIAS:filebeat-*')"
  uv run ogar operation create ... -i 'filebeat-*' -i '$ALIAS:filebeat-*'
MSG
