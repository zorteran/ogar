# Model danych OGAR

Legenda: ✔ wdrożone w Etapie 0 · ◻ zaprojektowane, wdrożenie w kolejnych etapach.
Uzasadnienie kształtu: [ADR-003](adr/ADR-003-model-grafow.md).

## 1. Tabele pierwszej klasy

| Tabela | Kolumny | |
|---|---|---|
| `operation` | `id, name (unikalna), phase, classification, team, scope JSONB, created_at` | ✔ |
| `query_ledger` | `id, operation_id, mission_id, intent_id, actor, backend, language, query_text, query_hash, time_from, time_to, target, duration_ms, hit_count, status, reject_reason, evidence_ref, classification, created_at` | ✔ |
| `evidence_object` | `sha256 (PK), size, media_type, storage_uri, classification, created_at` | ✔ |
| `audit_log` | `id, ts, actor_type, actor_id, action, object_ref, operation_id, outcome, detail JSONB` — append-only (trigger odrzuca UPDATE/DELETE/TRUNCATE) | ✔ |
| `graph_node` | `id, graph, scope, mission_id, kind, dedup_key, props JSONB, classification, created_by, created_at, updated_at`; UNIQUE(`graph, scope, kind, dedup_key`) | ✔ |
| `graph_edge` | `id, src_id, dst_id, kind, props JSONB, created_by, created_at`; UNIQUE(`src_id, dst_id, kind`) | ✔ |
| `hunt_anchor` | `hunt_node_id, target_node_id, kind` | ✔ (tabela), użycie ◻ |
| `mission`, `planner_todo`, `net_session_ref`, `worker_trace` | — | ◻ |

`scope` w `operation`:

```json
{
  "index_patterns": ["filebeat-*", "sonda1:logs-zeek-*"],
  "sensors": [], "segments": [],
  "time_from": "2026-11-24T00:00:00Z", "time_to": "2026-11-26T00:00:00Z",
  "allowed_actions": [],
  "limits": {"max_rows": 1000, "timeout_s": 60, "max_window_days": 31,
             "max_queries_per_intent": 30, "max_queries_per_mission": 500, "sample_size": 20}
}
```

Wzorce `*`, `_all`, `*:*`, wykluczenia i wyrażenia z przecinkami są odrzucane przy tworzeniu
operacji; okno musi mieć strefę czasową.

`query_ledger.status`: `ok`, `error`, `rejected_denylist`, `rejected_scope`,
`rejected_validation`, `rejected_budget`. Do budżetu liczą się `ok` i `error`.
`query_hash` = sha256(język + tekst po normalizacji białych znaków).

## 2. Grafy

Kolumna `graph` ∈ `env`, `threat`, `hunt`. Kolumna `scope` to id operacji (env, hunt) albo
`global` (threat). `props` jest walidowane modelem Pydantic przypisanym do `kind`
(`graphs/kinds.py`, `extra="forbid"`), a `dedup_key` wylicza ten sam model.

### Environment graph (per operacja)

| kind | props | dedup_key | |
|---|---|---|---|
| `data_stream` | `name, stream_kind` | nazwa (lower) | ✔ |
| `data_source` | `dataset, module, family (zeek/suricata/endpoint/other), doc_count, community_id, community_id_ratio, host_os_types` | dataset (lower) | ✔ |
| `sensor` | `name, sensor_kind, segment, tap_mode, direction, tls_visibility, retention_meta_days, retention_pcap_days, community_id` — atrybuty widoczności domyślnie `unknown` | `rodzaj:nazwa` | ✔ |
| `ecs_field` | `name, types, searchable, aggregatable` | nazwa | ✔ |
| `network_segment` | `name, cidrs` | nazwa (lower) | ✔ (model), import ◻ |
| `existing_rule` | `rule_id, name, enabled, rule_type, language, index_patterns, technique_ids, severity` | `rule_id` | ✔ |
| `key_terrain`, `host_group` | — | — | ◻ Etap 5 |

Krawędzie: `provides` (data_stream → data_source) ✔, `observed_on` (data_source → sensor) ✔,
`covers_technique` (existing_rule → technique) ✔, `monitors` (sensor → segment) ◻,
`contains_field` ◻ (patrz ograniczenia), `member_of` ◻.

### Threat graph (globalny)

| kind | props | dedup_key | |
|---|---|---|---|
| `technique` | `technique_id, name, stix_id, tactics, platforms, data_sources, is_subtechnique, revoked, deprecated` | ID techniki | ✔ |
| `actor`, `malware`, `campaign` | `external_id, name, stix_id, aliases, is_tool, revoked, deprecated` | ID zewnętrzne (G…, S…, C…) | ✔ |
| `cti_report`, `ioc` | — | — | ◻ Etap 4 |

Krawędzie: `uses`, `subtechnique_of`, `attributed_to` ✔; `reported_in`, `indicates` ◻.

### Hunt graph (per misja) ◻

Węzły: `mission, hypothesis, intent, query, observation, finding, lead, gap,
detection_candidate, note`. Krawędzie: `spawns, tests, executed_as, yields, supports, refutes,
derived_from, promotes_to`. Stany hipotezy: `open → testing → supported | refuted |
inconclusive(reason)`.

Inwarianty egzekwowane przez store (nie przez prompt):

1. `finding` wymaga co najmniej jednej `observation`, a każda `observation` — `query_ledger_id`
   ze statusem `ok` i niepustym `evidence_ref`. Inaczej zapis jest odrzucany.
2. `refuted` wymaga, by przynajmniej jedna sonda/źródło zakotwiczone do hipotezy miało
   widoczność inną niż `unknown`/`none` dla ruchu, którego hipoteza dotyczy; w przeciwnym razie
   dozwolone jest tylko `inconclusive` + węzeł `gap`.
3. `technique_id` w dowolnym węźle przechodzi `validate_technique_id` (status `valid`).

## 3. Evidence store

Plik pod `root/ab/cd/<sha256>`, zapis atomowy, tylko do odczytu, odczyt weryfikuje hash.
Wynik zapytania to kanoniczny JSON `{columns, rows, truncated}`
(`application/vnd.ogar.query-result+json`). PCAP-y dojdą w Etapie 2 pod tym samym interfejsem.

## 4. Znane ograniczenia modelu po Etapie 0

- `ecs_field` pochodzi z mapowań (`_field_caps`), nie z danych: pole może istnieć w szablonie
  i nie mieć ani jednej wartości (Filebeat mapuje cały ECS — w labie ~7 tys. pól).
  Krawędzi `contains_field` per źródło jeszcze nie ma; planner w Etapie 1 dostanie narzędzie
  sprawdzające wypełnienie pól dla konkretnego datasetu.
- Upserty zakładają jednego piszącego per (graf, zakres); ograniczenia UNIQUE są bezpiecznikiem.
- Jedna sonda z dwoma silnikami (Zeek i Suricata pod tą samą `observer.name`) to dziś dwa
  węzły `sensor`; scalenie w „sondę fizyczną" rozważymy przy mapie widoczności (Etap 5).
