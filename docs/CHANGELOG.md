# Changelog

## Etap 0 — Fundament (bez LLM) — 2026-11-25

### Dodane
- Szkielet repo: uv, ruff, mypy --strict, pytest, import-linter; `CLAUDE.md`, architektura,
  model danych, ADR-001..004.
- Konfiguracja `config.yaml` + `OGAR_*`; słownik klasyfikacji.
- Schemat bazy (Alembic 0001): `operation`, `graph_node`, `graph_edge`, `hunt_anchor`,
  `query_ledger`, `evidence_object`, `audit_log` (append-only przez trigger), rozszerzenie pgvector.
- Encja operacji z zakresem (ROE jako kod) i limitami zapytań.
- Interfejsy `SiemBackend` i `NetworkEvidenceBackend`, backendy in-memory, testy kontraktowe.
- Guard: inspekcja ES|QL, allowlista komend, zakres indeksów (w tym CCS) i okna czasowego,
  budżet, pre-check pól z podpowiedziami, dry-run, limit wierszy; query ledger; evidence store
  (sha256); deterministyczne streszczenia wyników.
- Backend Elastic (8.x/9.x): ES|QL, EQL, `field_caps`, discovery, odczyt reguł z Kibany,
  deep linki do Discover; transport z allowlistą (metoda, ścieżka).
- Loader ATT&CK STIX → threat graph; `validate_technique_id`.
- Discovery → environment graph: data streamy, źródła, pola, sondy, reguły; rozpoznanie
  Zeek/Suricata z danych; capability Community ID per źródło.
- Lab: `docker-compose.lab.yml` (Elasticsearch, Kibana, Filebeat, Zeek, Suricata, Arkime),
  generator syntetycznego PCAP, `lab/replay_pcap.sh`, `lab/make_api_key.sh`.
- `scripts/fetch_offline_bundle.sh`, `scripts/demo_stage0.sh`.
- CLI: `ogar db upgrade`, `operation create|list`, `attack load|check`, `discover`, `query`,
  `ledger list`. API: `/healthz`, odczyt operacji i ledgera.

### Zweryfikowane na labie (Elastic 9.3.0, Zeek LTS, Suricata 8.0.8, Arkime 5.8.2)
- Discovery wykrył 4 datasety Zeek i 1 Suricata, 2 sondy, Community ID w 4 z 5 źródeł.
- Zapytanie w zakresie → streszczenie + wiersz w ledgerze + dowód o zgodnym sha256.
- Indeks poza zakresem, okno poza operacją, `SHOW`, nieistniejące pole → odrzucone z wpisem
  w ledgerze i audycie. Zapis kluczem read-only → 403 po stronie klastra.

### Znane ograniczenia
- Walidacja pól ES|QL jest heurystyczna; rozstrzyga dry-run (ADR-004).
- `ecs_field` pochodzi z mapowań, nie z danych; brak krawędzi `contains_field`.
- Arkime: w labie działa import PCAP; konektor API viewera to Etap 2. Sesje Arkime nie mają
  w indeksie pola Community ID — do zbadania w Etapie 2 (viewer / fallback 5-tuple).
- KQL/Lucene niezaimplementowane; budżet liczy tylko zapytania wykonane (odrzucone nie).
- API bez uwierzytelniania (bind 127.0.0.1) — RBAC w Etapie 7.
