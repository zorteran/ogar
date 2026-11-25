# ADR-003: Model grafów

Status: przyjęty (Etap 0) · Data: 2026-11-25

## Kontekst
Trzy grafy: environment (per operacja), threat (globalny), hunt (per misja), spięte anchorami.
Wymagania: eksport/import operacji bez strat, proste migracje, atrybucja i klasyfikacja na
każdym obiekcie, struktura liczona przez program.

## Decyzja
- Jedna para tabel `graph_node` / `graph_edge` w Postgresie; kolumny `graph`, `scope`, `kind`,
  `dedup_key`, `props JSONB`. `hunt_anchor` osobno.
- `props` nigdy nie jest dowolne: każdy `kind` ma model Pydantic (`extra="forbid"`), który
  waliduje dane i **wylicza klucz dedup**. Agent nie podaje ani id, ani klucza.
- UNIQUE(`graph, scope, kind, dedup_key`); `scope` = id operacji albo `global`, żeby ograniczenie
  nie zależało od semantyki NULL.
- Byty z twardymi inwariantami i własnym cyklem życia są tabelami pierwszej klasy:
  `operation`, `query_ledger`, `evidence_object`, `audit_log` (później `mission`,
  `net_session_ref`, todolist).
- Krawędzie mogą łączyć grafy (`existing_rule` → `technique`).

## Odrzucone
- Neo4j / Apache AGE: drugi silnik do wdrożenia i backupu w zestawie wynośnym, osobny mechanizm
  eksportu; nasze zapytania grafowe są płytkie (sąsiedztwo, 2–3 skoki).
- Tabela per kind: kilkadziesiąt tabel i migracja przy każdym nowym typie węzła.

## Konsekwencje
- Zapytania po `props` wymagają indeksów wyrażeniowych/GIN — dodamy, gdy pojawi się potrzeba.
- Spójność `props` pilnuje aplikacja (store), nie baza. Każdy zapis idzie przez `graphs/store.py`.
- Zapis masowy: store czyta istniejące klucze raz i dopisuje różnicę (ATT&CK: ~2 tys. węzłów
  i ~19,5 tys. krawędzi w ok. 3 s).
