# Architektura OGAR

Dokument opisuje architekturę docelową i zaznacza, co jest wdrożone po Etapie 0.
Decyzje z uzasadnieniem: [ADR-001](adr/ADR-001-stack.md), [ADR-002](adr/ADR-002-petla-agentowa.md),
[ADR-003](adr/ADR-003-model-grafow.md), [ADR-004](adr/ADR-004-abstrakcja-backendow.md).

## 1. Idee przeniesione z ARTEX

ARTEX (autonomiczny pentest, AGPL-3.0) jest wyłącznie inspiracją — przeczytaliśmy README i
listing katalogów, kodu nie kopiujemy. Przenosimy wzorce:

| Wzorzec | W OGAR |
|---|---|
| Planner jako jedyny producent intencji, budzony zdarzeniami grafu z debounce; większość wybudzeń kończy się zerem intencji; każde wybudzenie to świeża sesja | planner misji (Etap 1) |
| Worker wykonuje dokładnie jedną intencję pobraną przez „claim" | worker z profilem `host` / `network` / `cti` |
| Dwa grafy: współdzielony i per zadanie, spięte anchorami | environment/threat graph + hunt graph + `hunt_anchor` |
| Strukturę (klucze dedup, relacje) liczy program, nie agent | `graphs/kinds.py`, `services/query.py` |
| Trwała todolist plannera z zależnościami | todolist per misja (Etap 1) |
| Przeszukiwanie trace'ów innych workerów | `search_worker_traces` (Etap 1) |
| Guard z listą blokad i znacznikiem w audycie | potok guarda + `audit_log` (`query.blocked`) |
| Nagrywające proxy MITM | query ledger (każde zapytanie do SIEM/Arkime) |
| Dyrektywa języka doklejana kodem | `language: pl|en` w konfiguracji (Etap 1) |

## 2. Komponenty

```
CLI / API (FastAPI) ──► services ──► Guard ──► SiemBackend / NetworkEvidenceBackend
                           │           │              │ (elastic | memory | arkime*)
                           │           ▼              ▼
                           │      Query ledger ◄── wynik ──► Evidence store (sha256)
                           ▼                                  │
                 Graph store (env / threat / hunt + anchors)  └─► ResultSummary (statystyki + top-N)
                           ▼
                 Postgres 16 (+pgvector), audit log, LISTEN/NOTIFY*          (* = kolejne etapy)
```

| Pakiet | Rola | Etap 0 |
|---|---|---|
| `ogar.domain` | modele bez I/O: `Operation`, `Scope`, `Limits`, `Actor`, `TimeRange` | ✔ |
| `ogar.db` | SQLAlchemy 2 (async), migracje Alembic | ✔ |
| `ogar.guard` | inspekcja ES|QL, polityka komend, sprawdzanie zakresu | ✔ |
| `ogar.services.query` | potok guarda — jedyne wejście do backendu SIEM | ✔ |
| `ogar.backends` | interfejsy, `memory`, `elastic` | ✔ (Arkime: Etap 2) |
| `ogar.evidence` | store content-addressed, deterministyczne streszczenia | ✔ |
| `ogar.graphs` | kindy węzłów/krawędzi, store z upsertem po kluczu dedup | ✔ (env, threat) |
| `ogar.attack` | loader ATT&CK STIX, walidacja technique ID | ✔ |
| `ogar.discovery` | job budujący environment graph | ✔ |
| `ogar.agents` | intake, planner, worker, reporter… | Etap 1+ |
| `ogar.actuator` | akcje zapisujące z approval gate | Etap 2/3 |

## 3. Potok guarda

Kolejność jest stała. Każda próba — przyjęta czy nie — zostawia jeden wiersz w `query_ledger` i
jeden w `audit_log`.

1. **Język** — backend musi go deklarować w `capabilities`.
2. **Polityka (allowlista komend ES|QL)** — źródło tylko `FROM`/`TS`; dozwolone komendy
   przetwarzające są wyliczone w `guard/policy.py`. `ROW`, `SHOW`, `ENRICH`, `EXPLAIN` i wszystko
   nieznane (w tym przyszłe komendy) → `rejected_denylist`.
3. **Zakres** — cele z `FROM` i `LOOKUP JOIN` (także `klaster:indeks` dla CCS) muszą mieścić się
   w `scope.index_patterns`; okno czasowe ⊆ okno operacji → inaczej `rejected_scope`.
   Cel z wildcardem jest dopuszczony tylko wtedy, gdy *każdy* indeks, do którego może się
   rozwinąć, jest objęty wzorcem (`logs-zeek-*` ⊆ `logs-*`, ale `logs-*` ⊄ `logs-zeek-*`).
4. **Budżet** — szerokość okna, liczba wykonanych zapytań per intent i per misja →
   `rejected_budget`.
5. **Pola** — identyfikatory z zapytania vs `field_caps` celu (heurystyka, podpowiada
   najbliższe nazwy).
6. **Dry-run** — ES|QL z `| LIMIT 0`, EQL z `size: 0`. To on rozstrzyga o poprawności;
   błąd → `rejected_validation` z komunikatem backendu i podpowiedziami z kroku 5. Backend bez
   dry-run: krok 5 jest wiążący.
7. **Wykonanie** — okno czasowe narzuca program (`filter` w ciele żądania, nie tekst zapytania),
   limit wierszy dokleja program.
8. **Dowód i streszczenie** — surowy wynik → evidence store (sha256) → `ResultSummary`
   (liczba wierszy, kardynalność i top wartości kolumn, histogram czasu, 20 próbek z obciętymi
   polami). Do wywołującego wraca tylko streszczenie i referencja.

### Trzy niezależne warstwy read-only

1. Guard (powyżej) — nie przepuszcza niczego poza zapytaniami odczytującymi w zakresie.
2. Transport HTTP backendu Elastic — allowlista `(metoda, ścieżka)` sprawdzana przed wysłaniem;
   reszta kończy się `WriteBlockedError` bez wyjścia na sieć.
3. API key z rolą read-only na wskazane index patterns (odpowiedzialność wdrożenia;
   `lab/make_api_key.sh` pokazuje minimalny zestaw uprawnień).

## 4. Discovery

`ogar discover` pyta backend wyłącznie o wzorce z zakresu operacji i zapisuje do environment
graph: data streamy, źródła danych (`event.dataset`), pola, sondy, istniejące reguły.

- Zeek/Suricata rozpoznawane z danych: `event.module`, prefiks datasetu, `observer.vendor/type`,
  obecność przestrzeni nazw `zeek.*` / `suricata.*` w dokumentach. Żadnych założeń o nazwach
  indeksów.
- Capability **Community ID** per źródło: odsetek dokumentów z `network.community_id`
  (próg 50%).
- Sondy powstają z `observer.name`; położenie, kierunek, widoczność TLS i retencja mają wartość
  `unknown`, dopóki analityk ich nie uzupełni. Ponowne discovery nie nadpisuje ręcznych wpisów.
- Reguły z Kibany (tylko odczyt) → `existing_rule` + krawędzie `covers_technique` do threat
  graph; ID techniki nieobecne w lokalnym bundlu trafia do ostrzeżeń, nie do grafu.

## 5. Agenci (Etap 1+, szkic)

`mission_intake` → hipotezy; `planner` (jedyny producent intencji, wybudzany `LISTEN/NOTIFY`
z debounce) → intencje z `anchor_ids` i profilem; `worker` × N wykonuje jedną intencję przez
`QueryService`; `detection_engineer`, `reporter`, `extractor`, `mainagent`. Pętla agentowa:
ADR-002. Hipotezy zamyka `conclude_hypothesis`; store odmawia `refuted`, gdy żadna sonda nie
widzi ruchu, którego hipoteza dotyczy.

## 6. Wdrożenie

`docker-compose.yml`: `postgres` (pgvector) + `api`, porty na 127.0.0.1. Konfiguracja:
`config.yaml` + zmienne `OGAR_*` (sekrety tylko w środowisku). Lab: `docker-compose.lab.yml`
(Elasticsearch, Kibana, Filebeat, jednorazowe Zeek/Suricata/Arkime) i `lab/replay_pcap.sh`.
Paczkę do sieci izolowanej buduje `scripts/fetch_offline_bundle.sh`.
