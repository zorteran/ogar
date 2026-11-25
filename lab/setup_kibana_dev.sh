#!/usr/bin/env bash
# Lab only: create the Kibana space "dev" and print an API key that may write detection rules
# in that space and nowhere else.
#
#   export OGAR_DETECTION__KIBANA_WRITE_API_KEY="$(lab/setup_kibana_dev.sh)"
set -euo pipefail
ES="${LAB_ES_URL:-http://127.0.0.1:9200}"
KB="${LAB_KIBANA_URL:-http://127.0.0.1:5601}"
PASS="${LAB_ELASTIC_PASSWORD:-ogar-lab-elastic}"
curl -s -o /dev/null -u "elastic:$PASS" -H 'kbn-xsrf: lab' -H 'Content-Type: application/json' \
  -X POST "$KB/api/spaces/space" -d '{"id":"dev","name":"DEV","description":"OGAR lab rule sandbox"}'
curl -sf -u "elastic:$PASS" -H 'Content-Type: application/json' -X POST "$ES/_security/api_key" -d '{
  "name": "ogar-rule-writer-dev",
  "role_descriptors": {
    "ogar_rule_writer_dev": {
      "cluster": [],
      "indices": [{"names": ["filebeat-*", "logs-*"], "privileges": ["read", "view_index_metadata"]}],
      "applications": [{
        "application": "kibana-.kibana",
        "privileges": ["feature_siemV3.all", "feature_siemV2.all", "feature_siem.all", "feature_securitySolutionRulesV1.all", "feature_actions.read"],
        "resources": ["space:dev"]
      }]
    }
  }
}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["encoded"])'
