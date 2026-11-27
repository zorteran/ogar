# Model danych OGAR

Stan po Etapach 0–7. Sekcje 1–4 opisują rdzeń z Etapu 0 (✔ = wdrożone już wtedy, ◻ = wdrożone
w późniejszych etapach, opis w sekcji 5).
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
  "sources": {"sonda07": ["filebeat-*"]},
  "sensors": [], "segments": [],
  "time_from": "2026-11-24T00:00:00Z", "time_to": "2026-11-26T00:00:00Z",
  "allowed_actions": [],
  "limits": {"max_rows": 1000, "timeout_s": 60, "max_window_days": 31,
             "max_queries_per_intent": 30, "max_queries_per_mission": 500, "sample_size": 20}
}
```

Wzorce `*`, `_all`, `*:*`, wykluczenia i wyrażenia z przecinkami są odrzucane przy tworzeniu
operacji (dla każdego źródła tak samo); okno musi mieć strefę czasową.

`index_patterns` to wzorce źródła głównego środowiska operacji, `sources` — wzorce pozostałych
źródeł (nazwy `^[a-z][a-z0-9_-]{0,31}$`, niepusta lista wzorców). Stary wiersz bez `sources`
ładuje się jako „tylko źródło główne”. `Scope.patterns_for(źródło)` jest jedynym pytaniem o
wzorce w całym kodzie; źródło spoza zakresu daje pustą listę. Kolumna `operation.environment`
wskazuje środowisko z konfiguracji (`environments.<nazwa>`).

`query_ledger.source` (migracja 0007) — nazwa skonfigurowanego źródła, do którego poszło
zapytanie (także odrzucone; dla nieistniejącego źródła — nazwa z żądania); `NULL` w wierszach
sprzed wielu źródeł. `query_ledger.backend` nadal mówi, jakiego rodzaju był backend
(`elastic`, `memory`, `none` gdy źródła nie udało się rozstrzygnąć).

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
| `data_stream` | `name, stream_kind, source` | nazwa (lower), dla źródła innego niż główne `źródło@nazwa` | ✔ |
| `data_source` | `dataset, module, family (zeek/suricata/endpoint/other), doc_count, community_id, community_id_ratio, host_os_types, fields, clusters, sources, source_docs` — `sources`: źródła trzymające dataset (główne pierwsze), `source_docs`: dokumenty per źródło, `doc_count` = suma, `fields` = suma zbiorów, `clusters` z kluczami `źródło/alias` dla źródeł innych niż główne; stare węzły bez `sources` = źródło główne | dataset (lower) — jeden węzeł na dataset | ✔ |
| `remote_cluster` | `alias, connected, skip_unavailable, mode, source` | alias (lower), dla innego źródła `źródło@alias` | ✔ (ADR-013) |
| `sensor` | `name, sensor_kind, segment, tap_mode, direction, tls_visibility, retention_meta_days, retention_pcap_days, community_id, cluster, source` — atrybuty widoczności domyślnie `unknown`; `source` = `null` dla źródła głównego | `rodzaj:[źródło@][klaster/]nazwa` | ✔ |
| `ecs_field` | `name, types, searchable, aggregatable` | nazwa | ✔ |
| `network_segment` | `name, cidrs` | nazwa (lower) | ✔ (model), import ◻ |
| `existing_rule` | `rule_id, name, enabled, rule_type, language, index_patterns, technique_ids, severity, source` | `rule_id`, dla innego źródła `źródło@rule_id` | ✔ |
| `host_inventory` | `hosts, source, imported_at` — hosty, które powinny raportować (`ogar inventory import`); jeden na operację | stały `inventory` | ✔ (ADR-011) |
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

### Hunt graph (per misja) — wdrożony w Etapie 1

Węzły: `mission, hypothesis, intent, query, observation, finding, lead, gap,
detection_candidate, note`. Krawędzie: `spawns, tests, executed_as, yields, supports, refutes,
derived_from, promotes_to`. Stany hipotezy: `open → testing → supported | refuted |
inconclusive(reason)`.

Inwarianty egzekwowane przez store (nie przez prompt):

1. `finding` wymaga co najmniej jednej `observation`, a każda `observation` — `query_ledger_id`
   ze statusem `ok` i niepustym `evidence_ref`. Inaczej zapis jest odrzucany.
2. `refuted` wymaga widoczności **każdej modelowanej rodziny** źródeł hipotezy (ADR-011): dla
   sieci — sonda z kierunkiem innym niż `unknown` pasującym do `traffic` (pominięte `traffic` =
   `any`); dla endpointu — raportowanie wszystkich hostów z `hypothesis.hosts` albo, gdy puste,
   z inwentarza operacji (`host_inventory`); rodzina `other` nie jest modelowana. W przeciwnym
   razie dozwolone jest tylko `inconclusive` + węzeł `gap` (`sensor_visibility` /
   `host_coverage` / `data_source`). `Hypothesis.hosts` — konkretne hosty hipotezy (puste =
   całe środowisko).
3. `technique_id` w dowolnym węźle przechodzi `validate_technique_id` (status `valid`).

## 3. Evidence store

Plik pod `root/ab/cd/<sha256>`, zapis atomowy, tylko do odczytu, odczyt weryfikuje hash.
Wynik zapytania to kanoniczny JSON `{columns, rows, truncated}`
(`application/vnd.ogar.query-result+json`). PCAP-y dojdą w Etapie 2 pod tym samym interfejsem.

## 4. Znane ograniczenia modelu po Etapie 0

- `ecs_field` pochodzi z mapowań (`_field_caps`), nie z danych: pole może istnieć w szablonie
  i nie mieć ani jednej wartości (Filebeat mapuje cały ECS — w labie ~7 tys. pól).
  Krawędzi `contains_field` per źródło jeszcze nie ma; narzędzie `find_fields` z datasetem
  sprawdza wypełnienie pól i oznacza puste jako `EMPTY` (ADR-011).
- Upserty zakładają jednego piszącego per (graf, zakres); ograniczenia UNIQUE są bezpiecznikiem.
- Jedna sonda z dwoma silnikami (Zeek i Suricata pod tą samą `observer.name`) to dziś dwa
  węzły `sensor`; scalenie w „sondę fizyczną" rozważymy przy mapie widoczności (Etap 5).

## 5. Uzupełnienia po Etapach 1–7

### Tabele

| Tabela | Kolumny (skrót) | Etap |
|---|---|---|
| `mission` | `id, operation_id, title, input_kind, input_text, status, summary, report_md, window_from, window_to, parent_mission_id, classification, created_by, created_at, closed_at` | 1, 7 |
| `planner_todo` | `id, mission_id, text, status, depends_on, created_at` | 1 |
| `agent_step` | ślad każdego kroku agenta: `mission_id, operation_id, intent_id, role, run_id, kind (llm/tool), tool_name, tool_args, text, ok, prompt_tokens, completion_tokens, duration_ms` | 1 |
| `mission_event` | feed dla UI/SSE: `id, mission_id, operation_id, ts, kind, actor, payload` | 1 |
| `action_request` | approval gate: `id, operation_id, mission_id, kind, summary, params, status (pending/approved/rejected/executed/failed), requested_by, decided_by, result` | 2 |
| `hunt_schedule` | `id, operation_id, mission_id, interval_hours, window_hours, enabled, last_run_at, last_mission_id` | 7 |
| `hunt_memory` | `id, operation_id, mission_id, kind, text, text_hash, meta, embedding (JSON), embedding_vec (pgvector)` | 7 |
| `api_token` | `id, name, role, token_sha256, revoked, last_used_at` | 7 |
| `operation.environment` | środowisko, do którego należy operacja | 7 |
| `asset` | zasób środowiska (nie operacji): `id, environment, kind (host/ip/subnet/account/service), key (znormalizowany), names, ips, os, first_seen, last_seen, seen_in, origin (discovery/import/manual), classification`; UNIQUE `(environment, kind, key)` | ADR-013 |
| `asset_fact` | stwierdzenie człowieka o zasobie: `id, environment, subject_kind (host/ip/cidr/account), subject (znormalizowany), role, statement (≤500 zn.), expected_behaviour (≤300 zn.), author_type, author_id, created_at, valid_until, revoked_at, revoked_by, classification` | ADR-013 |

### Wiedza o środowisku (`asset`, `asset_fact`)

Klucz to `Operation.environment` (łańcuch), więc wiedza przeżywa operacje i jest wspólna dla
wszystkich operacji tego środowiska.

- **`asset`** — budowany przez `ogar discover` (`knowledge/inventory.py::sync_assets_from_env`:
  hosty z `reporting_hosts` zbiorów endpointowych, sondy, key terrain, inwentarz hostów) i
  uzupełniany ręcznie. `key` normalizuje kod: host przez `normalise_host` (krótka etykieta DNS,
  małe litery), IP i podsieć w formie kanonicznej `ipaddress`, konto małymi literami. `seen_in`
  to krótka lista słowników (`{"dataset": …}`, opcjonalnie `cluster`), ograniczona do 50 wpisów.
  Ponowne discovery odświeża `last_seen` i dopisuje nazwy/adresy/`seen_in`, niczego nie kasuje.
- **`asset_fact`** — fakt jest **dopisywany i odwoływany, nigdy edytowany ani kasowany**:
  usługa ma tylko `add_fact` i `revoke_fact` (kto i kiedy w `revoked_by`/`revoked_at`); trigger
  bazodanowy nie został dodany, bo trigger z `audit_log` jest związany z tą jedną tabelą.
  Każde dodanie, odwołanie i import ma wiersz w `audit_log` (`asset_fact.add`,
  `asset_fact.revoke`, `asset_fact.import`, `asset.upsert`).
- Słownik ról (`knowledge.models.Role`): `vulnerability_scanner`, `printer`,
  `domain_controller`, `dns_server`, `proxy`, `mail_server`, `file_server`, `web_server`,
  `database`, `backup_server`, `monitoring`, `jump_host`, `admin_workstation`,
  `network_device`, `iot`, `honeypot`, `other`.
- Dopasowanie (`KnowledgeService.facts_for`) robi program: IP dokładnie albo przez CIDR, host po
  normalizacji, konto po zapisie małymi literami; wiązanie nazwa ↔ IP przez `asset`; fakty
  odwołane i wygasłe są pomijane; wynik ma najwyżej 8 pozycji, od najbardziej szczegółowej
  (dokładny host/IP, potem CIDR od najdłuższego prefiksu, potem najnowsze).
- Fakt jest kontekstem, nie wyłączeniem: ustalenie zapisuje krótkie id pasujących faktów w
  `props.context_facts`, raport je pokazuje, a zapytania, wagi i werdykty się nie zmieniają.

`input_kind` misji: `text`, `alert`, `coverage_gap`, `anomaly`, `ioc_sweep`, `mcp`.

### Kindy węzłów

- **hunt**: `hypothesis` (statement, technique_ids, data_sources, traffic, status,
  conclusion_reason), `intent` (profile, status, outcome), `observation` (text, ledger_id,
  evidence_ref, stance, net_session_refs), `finding` (title, description, severity,
  technique_ids, observation_ids, entities), `lead` (status, assignee), `gap` (missing,
  subject), `note`, `detection_candidate` (kind, status, stage, stage_history, artifact_refs,
  validation, backtest), `emulation_result` (verdict detected/missed/not_run),
  `detection_feedback` (true/false positive).
- **env**: dodatkowo `threat_focus` (aktorzy, techniki, raporty istotne dla operacji),
  `key_terrain`, `baseline` (sekcje: top talkers, usługi, cele, DNS, TLS, UA, auth, procesy),
  `asset_profile` (profil jednego IP / hosta: źródło → facet → [(klucz, licznik)], `truncated`,
  `skipped`; klucz `encja|etykieta`).
- **threat**: dodatkowo `tactic`, `cti_report`, `ioc` (status active/expired/false_positive,
  sightings). Technika ma `data_sources` = komponenty danych ATT&CK wyprowadzone ze strategii
  detekcji (ATT&CK ≥ 18 nie ma już `x_mitre_data_sources`).

### `net_session_ref`

Nie jest osobną tabelą: to lista w `observation.props.net_session_refs` —
`community_id, src_ip, src_port, dst_ip, dst_port, protocol, first_packet, sensor, arkime_node,
arkime_id, pcap_evidence_ref, deep_link`. Powstaje w `pivot_community_id` i `arkime_sessions`,
program dołącza ją do obserwacji cytującej dany `ledger_id`.

### Archiwum operacji

`ogar operation export` → `tar.gz`: `manifest.json` (wersja formatu, liczby wierszy i sha256 per
tabela), `tables/*.jsonl`, `evidence/<sha256>`. Import weryfikuje sumy przed zapisem, zachowuje
UUID-y, mapuje węzły istniejące pod tym samym kluczem dedup (globalny threat graph) i jest
idempotentny. `archive.digest()` daje odcisk treści operacji niezależny od id zastępczych.
