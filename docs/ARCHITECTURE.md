# Architektura OGAR

Dokument opisuje architekturę po Etapach 0–7. Decyzje z uzasadnieniem są w [ADR-ach](adr/)
(001 stack, 002 pętla agentowa, 003 grafy, 004 backendy, 005 UI, 006 zdarzenia i silnik,
007 profile workera, 008 detekcje i actuator, 009 drugi SIEM i środowiska, 010 pamięć, MCP,
014 frontend). Projekt interfejsu: [UX.md](UX.md).

## 1. Idee przeniesione z ARTEX

ARTEX (autonomiczny pentest, AGPL-3.0) jest wyłącznie inspiracją — przeczytaliśmy README i
listing katalogów, kodu nie kopiujemy. Przenosimy wzorce:

| Wzorzec | W OGAR |
|---|---|
| Planner jako jedyny producent intencji, budzony zdarzeniami grafu z debounce; większość wybudzeń kończy się zerem intencji; każde wybudzenie to świeża sesja | planner misji |
| Worker wykonuje dokładnie jedną intencję pobraną przez „claim" | worker z profilem `host` / `network` / `cti` |
| Dwa grafy: współdzielony i per zadanie, spięte anchorami | environment/threat graph + hunt graph + `hunt_anchor` |
| Strukturę (klucze dedup, relacje) liczy program, nie agent | `graphs/kinds.py`, `services/query.py` |
| Trwała todolist plannera z zależnościami | todolist per misja |
| Przeszukiwanie trace'ów innych workerów | `search_worker_traces`, `get_worker_trace` |
| Guard z listą blokad i znacznikiem w audycie | potok guarda + `audit_log` (`query.blocked`) |
| Nagrywające proxy MITM | query ledger (każde zapytanie do SIEM/Arkime) |
| Dyrektywa języka doklejana kodem | `language: pl|en` w konfiguracji, dyrektywa w `agents/deps.py` |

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

| Pakiet | Rola |
|---|---|
| `ogar.domain` | modele bez I/O: `Operation`, `Scope`, `Limits`, `Actor`, `TimeRange` |
| `ogar.db` | SQLAlchemy 2 (async), migracje Alembic 0001–0004 |
| `ogar.guard` | inspekcja ES|QL i PPL, allowlista komend, sprawdzanie zakresu |
| `ogar.services.query` / `.network` | potok guarda dla SIEM i dla Arkime — jedyne wejścia do backendów |
| `ogar.backends` | interfejsy, `memory`, `elastic`, `opensearch` (PPL + koperta `_search`), `arkime`; wspólny read-only transport; `search_envelope` — wykonanie koperty wspólne dla Elastica i OpenSearch |
| `ogar.evidence` | store content-addressed (sha256), deterministyczne streszczenia |
| `ogar.graphs` | kindy węzłów/krawędzi (env, threat, hunt), store z upsertem po kluczu dedup |
| `ogar.attack` | loader ATT&CK STIX (techniki, taktyki, komponenty danych), walidacja technique ID |
| `ogar.discovery` | job budujący environment graph |
| `ogar.hunt` | serwis hunt graph z inwariantami, zdarzenia, misje z alertów, re-run/diff/harmonogramy |
| `ogar.analytics` | prymitywy: beaconing, DNS, Community ID; renderowanie wyników dla LLM |
| `ogar.llm`, `ogar.agents` | klient OpenAI-compatible, pętla agentowa, role: intake, planner, worker, reporter, detection_engineer, extractor, mainagent; silnik misji |
| `ogar.detection` | artefakty reguł, backtest, Suricata, publikacja, Detection Review |
| `ogar.actuator` | approval gate i executory akcji zapisujących |
| `ogar.cti`, `ogar.coverage` | ekstrakcja raportów, IOC i sweep; macierz pokrycia, warstwy Navigatora, misje z luk |
| `ogar.dco` | fazy i checklisty, teren, baseline i anomalie, SITREP/raport/pakiet/AAR, archiwum operacji |
| `ogar.emulation` | testy Atomic Red Team na hostach z allowlisty, weryfikacja detected/missed |
| `ogar.memory` | pamięć huntów (embeddingi lub leksykalnie) |
| `ogar.playbooks` | playbooki huntów (Agent Skills): loader, selekcja i render do promptu workera |
| `ogar.mcpserver`, `ogar.api`, `ogar.web`, `ogar.cli` | serwer MCP, API z RBAC i SSE, UI bez builda i bez zależności (ADR-014), CLI |

### Zadania w tle i przegląd ustaleń (API)

Praca, która była tylko w CLI, ma endpointy; wszystko idzie tymi samymi serwisami (SIEM wyłącznie
przez guarda), a każdy start i koniec zadania zostawia wiersz w `audit_log` (`job.start`,
`job.finish`) oraz zdarzenie operacji (`job.started`, `job.finished`).

| Endpoint | Rola | Opis |
|---|---|---|
| `POST /api/operations/{id}/jobs` | analyst | start zadania; treść z polem `kind`: `ioc_sweep`, `baseline`, `detection`; 201 + zadanie, 409 gdy w operacji działają już 2 zadania |
| `GET /api/operations/{id}/jobs`, `GET /api/jobs/{job}` | viewer | zadania operacji (najnowsze pierwsze; rejestr w pamięci, ostatnie 50 na operację) i pojedyncze zadanie: `status` `running`/`done`/`failed`, `result`, `error` |
| `POST /api/operations/{id}/detections/{kandydat}/publish` | analyst | jak `ogar detection publish`: tylko tworzy wnioski w bramce zatwierdzeń, niczego nie wykonuje |
| `GET /api/operations/{id}/findings?review=none\|confirmed\|false_positive\|benign\|any&limit=` | viewer | ustalenia ze wszystkich misji operacji z ostatnią oceną analityka lub `null` |

### Stała kolejka triage alertów (`ogar.hunt.alert_queue`)

Triage jednej sygnatury ręcznie (`ogar mission from-alert`) działa dalej; kolejka robi to samo
jako stały proces. **Grupa alertów** (węzeł `alert_group` w grafie `env`, scope = id operacji)
to jedna sygnatura na jednym hoście (alerty sieciowe bez `host.name`: adres źródłowy, inaczej
`-`); klucz dedup liczy kod z (rodzaj pola sygnatury, sygnatura, encja). Rodzaj: `detection_engine`
(`kibana.alert.rule.name`), `sensor` (`suricata.eve.alert.signature`), `log_rule` (`rule.name`
bez dwóch poprzednich). Poziom ważności i techniki bierze się z `kibana.alert.severity` oraz
`kibana.alert.rule.threat.technique.id` (techniki sprawdzane w lokalnym ATT&CK, nieznane
odpadają).

- **`sync`**: jedno zapytanie grupujące (ES|QL `STATS ... BY`) na każde pole sygnatury w scope
  (najwyżej trzy), wyłącznie przez `QueryService.run`; upsert grup, wiersz audytu `alerts.sync`.
- **Stany:** `new` → `triaging` → `triaged` (z werdyktem `true_positive` / `false_positive` /
  `needs_review`) albo `failed`. Grupa oznaczana jest `triaging` (z id misji) *przed* pracą;
  awaria daje `failed`, nigdy wiszące `triaging` (po twardym zabiciu procesu następny przebieg
  oznacza taką grupę jako `failed`). Werdykt liczy kod z hipotez misji: jakakolwiek `supported`
  to `true_positive`; wszystkie zamknięte i wszystkie `refuted` to `false_positive`; reszta
  (inconclusive, mieszane, wymuszone zamknięcie, błąd) to `needs_review`.
- **Ponowne otwarcie:** grupa `triaged` wraca do `new` tylko gdy jej `last_seen` jest nowszy niż
  przy triage **i** minęło `alerts.retriage_hours` (domyślnie 24); `failed` jest ponawiana po
  tym czasie. Hałaśliwa reguła nie spali budżetu.
- **Budżety** (`alerts:` w `config.yaml`): `max_per_run` (3) i `max_per_day` (20, liczone z
  `triaged_at` z ostatnich 24 h); kolejność: ważność (critical…low, `unknown` na końcu), potem
  najnowszy `last_seen`, potem liczba alertów; poniżej `min_severity` (low) grupa jest
  pomijana, ale `unknown` (alerty sond nie mają ważności) zawsze się kwalifikuje. Misje idą
  ściśle po jednej; kolejkę danej operacji trzyma advisory lock (`hunt/lease.py`,
  `queue_lease`), więc dwa równoległe przebiegi (cron, API) nie robią triage tej samej kolejki
  — drugi zwraca `busy`.
- **Aktor:** misje z kolejki mają aktora systemowego `alert-triage`, a ręczne `triage-one` —
  człowieka. Każdy start i koniec triage ma wiersz audytu (`alerts.triage.start` / `.finish`).
- **OGAR nigdy nie zmienia alertów w SIEM** (nie zamyka ich ani nie zmienia statusu w Kibanie):
  grupa, stan i werdykt to wyłącznie ewidencja OGAR; SIEM jest czytany tak jak zawsze.

Wejścia: CLI `ogar alerts sync|list|triage|triage-one|run-due`; API `GET
/api/operations/{id}/alerts?state=&verdict=&limit=` (viewer) oraz zadania `alert_sync` i
`alert_triage` (analyst; `{"limit": N, "group": "<id>"}`).

## 3. Potok guarda

Kolejność jest stała. Każda próba — przyjęta czy nie — zostawia jeden wiersz w `query_ledger` i
jeden w `audit_log`.

1. **Język** — backend musi go deklarować w `capabilities`.
2. **Polityka (allowlista komend ES|QL)** — źródło tylko `FROM`/`TS`; dozwolone komendy
   przetwarzające są wyliczone w `guard/policy.py`. `ROW`, `SHOW`, `ENRICH`, `EXPLAIN` i wszystko
   nieznane (w tym przyszłe komendy) → `rejected_denylist`.
3. **Źródło i zakres** — najpierw źródło (ADR-013): środowisko operacji musi być skonfigurowane
   w tej instancji, a źródło (domyślnie główne środowiska) musi do niego należeć, inaczej
   `rejected_scope`. Potem cele z `FROM` i `LOOKUP JOIN` (także `klaster:indeks` dla CCS) muszą
   mieścić się we wzorcach zakresu **tego źródła** (`Scope.patterns_for`); źródło, którego zakres
   nie wymienia, nie ma wzorców, więc wszystko na nim jest poza zakresem. Okno czasowe ⊆ okno
   operacji → inaczej `rejected_scope`.
   Cel z wildcardem jest dopuszczony tylko wtedy, gdy *każdy* indeks, do którego może się
   rozwinąć, jest objęty wzorcem (`logs-zeek-*` ⊆ `logs-*`, ale `logs-*` ⊄ `logs-zeek-*`).
4. **Budżet** — szerokość okna, liczba wykonanych zapytań per intent i per misja →
   `rejected_budget`.
5. **Pola** — identyfikatory z zapytania vs `field_caps` celu (heurystyka, podpowiada
   najbliższe nazwy).
   Odrzucenie dostaje dodatkowo (tylko w prezentacji dla agenta) jedną deterministyczną
   wskazówkę naprawczą z `guard/hints.py`; ledger i audyt przechowują surowy powód.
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

### Źródła i środowiska (ADR-013, krok b)

- **Źródło** = jedno połączenie: backend SIEM (`elastic` / `opensearch` / `memory`) z własnym
  adresem, kluczem, CA i Kibaną oraz opcjonalnie własny backend dowodów sieciowych (Arkime).
  **Środowisko** = nazwany zbiór źródeł z jednym głównym (`primary`). Operacja należy do jednego
  środowiska; jej zakres to wzorce indeksów per źródło: `Scope.index_patterns` = wzorce źródła
  głównego, `Scope.sources` = wzorce pozostałych (`{źródło: [wzorce]}`). Operacja zapisana przed
  tą zmianą ma tylko `index_patterns`, czyli „tylko źródło główne”.
- Jedno zapytanie trafia do jednego źródła; OGAR nigdy nie scala wyników z dwóch połączeń.
- **OpenSearch** nie ma ES|QL: tekst wolny to PPL, ale narzędzia strukturalne workera (find_events,
  beacon_stats, dns_stats, timeline_around, pivot, baseline, IOC sweep…) idą zawsze przez kopertę
  `_search` (ADR-015, `EventService.uses_search`). Koperta daje na OpenSearch 2.19 te same wiersze
  co na Elasticsearch (test `tests/integration/test_dsl_parity_opensearch.py`, ~70 przypadków).
  Ograniczenia: brak statusu per klaster (`remote_clusters()` puste), brak narzędzia na wolny PPL
  (`esql_query` zwraca tam komunikat „not available on this backend”), narzędzia z tekstowym
  warunkiem ES|QL (`beacon_stats.where`, część sekcji baseline) są pomijane z tą informacją.
  `QueryService` trzyma backend per źródło wszystkich skonfigurowanych środowisk; cache pól,
  cache zdalnych klastrów i ledger są per źródło (kolumna `query_ledger.source`). Budżet zapytań
  (per intent / misja) liczy się łącznie dla wszystkich źródeł — podział na źródła go nie
  omija. `NetworkService` ma backend per źródło (może go nie mieć).
- Narzędzia workera: źródło wybiera kod. Narzędzia z datasetem biorą jedyne źródło w zakresie,
  które go trzyma (z grafu środowiska); przy kilku — błąd z listą kandydatów i prośba o
  `source=`; przy żadnym — błąd. `esql_query` i narzędzia bez datasetu (`timeline_around`,
  `process_tree`, `pivot_community_id`, narzędzia Arkime) biorą `source=` albo źródło główne.
  Argument `source` i linia `SOURCES:` w promptach istnieją tylko, gdy zakres operacji obejmuje
  więcej niż jedno źródło.
- Konsumenci spoza agentów (alerty, baseline, przegląd detekcji, backtest, weryfikacja emulacji,
  inżynier detekcji, deep linki, zapis reguł do Kibany, akcje Arkime) używają źródła głównego
  środowiska operacji; sweep IOC iteruje po źródłach zakresu.

## 4. Discovery

`ogar discover` pyta backend wyłącznie o wzorce z zakresu operacji i zapisuje do environment
graph: data streamy, źródła danych (`event.dataset`), pola, sondy, istniejące reguły. Przy
kilku źródłach pyta każde osobno (źródło główne pierwsze) i łączy wynik tylko w grafie: dataset
obecny na dwóch źródłach to **jeden** węzeł `data_source` z listą `sources` i licznikami
`source_docs`; sondy, zdalne klastry, strumienie i reguły innych źródeł to osobne węzły
(klucz z prefiksem `źródło@`), więc alias `sonda01` na dwóch źródłach to dwa węzły.

- Zeek/Suricata rozpoznawane z danych: `event.module`, prefiks datasetu, `observer.vendor/type`,
  obecność przestrzeni nazw `zeek.*` / `suricata.*` w dokumentach. Żadnych założeń o nazwach
  indeksów.
- Capability **Community ID** per źródło: odsetek dokumentów z `network.community_id`
  (próg 50%).
- Sondy powstają z `observer.name`; położenie, kierunek, widoczność TLS i retencja mają wartość
  `unknown`, dopóki analityk ich nie uzupełni. Ponowne discovery nie nadpisuje ręcznych wpisów.
- Reguły z Kibany (tylko odczyt) → `existing_rule` + krawędzie `covers_technique` do threat
  graph; ID techniki nieobecne w lokalnym bundlu trafia do ostrzeżeń, nie do grafu.

## 5. Agenci i silnik misji

| Rola | Co robi | Narzędzia (mały zestaw, ścisłe JSON Schema) |
|---|---|---|
| `mission_intake` | wejście (tekst, technika, CTI, alert, anomalia) → 1–2 hipotezy; sprawdza telemetrię w environment graph; dostaje wspomnienia z pamięci huntów | `propose_hypothesis`, `done` |
| `planner` | jedyny producent intencji; rozstrzyga hipotezy; zamyka misję | `assign_intent`, `conclude_hypothesis`, `todo_add`, `todo_done`, `close_mission`, `done` |
| `worker` | jedna intencja, profil `network` / `pcap` / `host` / `cti` (ADR-007) | zapytania i analityka przez guard, `pivot_community_id`, `record_*`, `finish` |
| `detection_engineer` | finding → reguła + walidacja + backtest + triage guide | `propose_elastic_rule`, `propose_threshold_rule`, `propose_suricata_rule` |
| `extractor` | raport CTI → TTP z dosłownym cytatem | `report_ttp`, `search_techniques`, `done` |
| `reporter` | tylko akapit podsumowania; treść raportów składa program | — |
| `mainagent` | czat HITL w misji: odpowiedzi ze stanu, hipoteza, wskazówka, decyzja o tropie | `add_hypothesis`, `add_hint`, `set_lead`, `answer` |

Silnik (ADR-006): intake → [wybudzenie plannera → workery wykonują intencje → zmiana grafu →
debounce → kolejne wybudzenie]* → zamknięcie → raport PEAK → zapis do pamięci huntów.
Każde wybudzenie plannera to świeża sesja nad bieżącym stanem; ciągłość daje graf i todolist.

Reguły egzekwowane w `hunt/service.py`, niezależnie od tego, co „wymyśli" model:

- technique ID musi być ważne w lokalnym bundlu ATT&CK;
- obserwacja wymaga udanego zapytania z ledgera z zapisanym dowodem; finding wymaga obserwacji;
- hipoteza bez dostępnej telemetrii powstaje od razu jako `inconclusive` z węzłem `gap`;
- `refuted` jest odrzucane, gdy którakolwiek modelowana rodzina źródeł hipotezy nie jest widoczna:
  żadna sonda nie widzi ruchu (`unknown` nigdy nie liczy się jako „widzi"; pominięte `traffic` =
  dowolny kierunek) albo część hostów nie wysyła telemetrii endpointowej (inwentarz hostów lub
  `hypothesis.hosts`, ADR-011) — zostaje `inconclusive` + `gap`;
- limit intencji na hipotezę i budżet zapytań per intent/misja.

Inwentarz hostów (węzeł `host_inventory`) powstaje z pliku (`ogar inventory import`) albo z
obiektów `computer` Active Directory / LDAP (`ogar inventory sync`, `dco/directory_sync.py`; odczyt
tylko do odczytu w `backends/directory/computers.py`, stronicowany, z limitem). Synchronizacja
odrzuca konta wyłączone i nieaktywne (`stale_days`), scala domeny po nazwie hosta, zapamiętuje
pochodzenie, system i flagę kontrolera domeny, a niedostępny katalog nigdy nie zmniejsza
inwentarza po cichu. Kontrolery domeny trafiają do wiedzy o środowisku wyłącznie jako propozycje
faktów (ADR-016). Konfiguracja: `inventory.directories` (docs/DEPLOYMENT.md).

Reguły progowe (`propose_threshold_rule`): tam, gdzie ES|QL jest zablokowany (zdalne klastry bez
licencji), a EQL nie umie liczyć, inżynier detekcji dostarcza wyłącznie strukturę — `dataset`, filtry
(`eq/ne/gt/gte/lt/lte/exists/missing`, bez `contains`: wildcardy KQL rozróżniają wielkość liter, a
backtest nie), `group_by`, `min_count`, opcjonalnie `distinct_field` + `distinct_at_least` i
`window_minutes`. Zapytanie KQL pisze program (`render_kql`), payload Kibany ma `type: threshold`,
`language: kuery` i blok `threshold` (zawsze `enabled: false`). Backtest to jedno zapytanie grupujące
na dobę okna (ścieżka ES|QL albo search — wybiera `EventService`); progi stosuje kod: sumuje liczniki,
liczy różne wartości i uznaje parę (doba, grupa) za trafienie, a „na finding" — gdy któraś wartość
`group_by` pasuje do encji findingu. Backtest liczy w dobach, reguła w `window_minutes`, więc grupa,
która przekracza próg dopiero w skali doby, nie odpali — walidacja zapisuje to w `notes`. Sigma nie
powstaje dla reguł progowych.

### Playbooki huntów (`ogar.playbooks`)

Playbook to mała paczka wiedzy w formacie Agent Skills (`<nazwa>/SKILL.md`: frontmatter YAML +
markdown; wbudowane w `src/ogar/playbooks/library/`, własne w katalogu `playbooks.path`, o tej
samej nazwie wygrywa własny). To wiedza, nie kod: nic nie uruchamia i nie omija guarda — worker
nadal używa zwykłych narzędzi. Wybiera je program (`select`), nie LLM: technika playbooka równa
się technice hipotezy albo jest jej rodzicem (lub odwrotnie), choć jeden wzorzec datasetu
(`fnmatch`) pasuje do datasetu dostępnego workerowi (`data_sources` hipotezy, a gdy puste —
datasety z discovery operacji) i profil to `any` albo profil intencji. Kolejność: dokładna technika,
potem więcej pasujących datasetów, potem nazwa; limit `playbooks.max_per_intent` (domyślnie 2).
Bloki ```` ```find_events ```` w sekcji `## Queries` to argumenty narzędzia `find_events`
(walidowane przez `EventsArgs` przy ładowaniu). Przed wstrzyknięciem program sprawdza każdy blok
względem pól źródła (`field_caps`) i dostępnych datasetów — blok, którego nie da się tu wykonać,
jest zastępowany linią `(query omitted: ...)`. Tekst trafia na koniec promptu użytkownika workera
(nie systemowego), maksymalnie 4500 znaków; nadmiar odcina cały najniżej oceniony playbook, nigdy
fragment tekstu. Limity ładowania: treść ≤ 2200 znaków, ≤ 4 bloki zapytań; łamiący reguły
playbook jest odrzucany z komunikatem (błędy własnych playbooków trafiają do logu i `ogar playbook
check`, nigdy nie przerywają misji). Ślad: zdarzenie misji `playbook.applied` oraz lista nazw w
sekcji intencji raportu. CLI: `ogar playbook list|show|check`; wyłącznik `playbooks.enabled`.

## 5a. Sieć ↔ host

`pivot_community_id` w jednym wywołaniu zwraca skorelowane: logi Zeek, alerty/flow Suricaty,
zdarzenia sieciowe z endpointów (z procesem odpowiedzialnym za ruch) oraz sesje Arkime z
referencją PCAP w evidence store i deep linkiem do UI. Fallback bez Community ID: 5-tuple.
Nazwę pola Community ID w Arkime system odczytuje z API viewera.

## 5b. Detekcje, CTI, pokrycie, DCO

- **Detekcje** (ADR-008): kandydat = reguła + testy/backtest + triage guide; publikacja tylko
  jako akcja czekająca na „Approve".
- **Coverage engine**: technika × (telemetria host? telemetria sieciowa i która sonda? reguła?
  hunt? wynik), liczona z trzech grafów; cztery warstwy ATT&CK Navigator; misje z luk według
  priorytetu (relewancja aktora/raportu × brak pokrycia × dostępność telemetrii).
- **IOC sweep**: deterministyczny, bez LLM, z własnym cyklem życia wskaźników.
- **Tryb DCO**: fazy z checklistami liczonymi z faktów, baseline i anomalie (key terrain
  podnosi wynik), SITREP, raport końcowy, pakiet przekazania (ZIP), AAR, eksport/import operacji
  z weryfikacją bezstratności (`digest`).
- **Profil zachowania zasobu** (`dco/asset_profile.py`): deterministyczny obraz „co jest normalne
  dla tego hosta / adresu”, obok baseline'u całego środowiska. Encja to adres IP albo nazwa
  hosta (rodzaj wynika z wartości). Fasety to po jednym zapytaniu grupującym (licznik na klucz,
  limit 200, bez ograniczenia do datasetu): dla IP `out_ports`, `out_destinations`, `in_ports`,
  `in_sources`, `dns_names`; dla hosta `processes`, `parent_processes`, `users`,
  `out_destinations`, `out_ports`. Zapytania idą przez `deps.events.events` (ES|QL albo search,
  jak w baseline), osobno na każdym źródle zakresu; facet bez pól na źródle, odrzucone zapytanie
  albo niepełna odpowiedź klastra są zapisane z powodem (`skipped`), facet z pełnym limitem jest
  oznaczony jako `truncated`. Wynik to węzeł env `asset_profile` (klucz `encja|etykieta`).
  `compare_profiles` (czysta funkcja) daje klucze `new` i `gone`; lista referencyjna obcięta
  limitem lub niepełna nie dowodzi, że klucz jest nowy — wtedy trafia do `possibly_new`
  i `uncertain`, a facet pominięty po którejś stronie do `not_compared`. CLI:
  `ogar baseline asset-compute | asset-show | asset-diff`; narzędzie workera `asset_profile`
  (profile `network` i `host`) liczy bieżące okno bez zapisu i porównuje je z zapisanym profilem
  `reference`; bez niego mówi wprost, że nie ma punktu odniesienia i niczego nie wolno nazwać
  „nowym” ani „normalnym”.

## 6. Wdrożenie

`docker-compose.yml`: `postgres` (pgvector) + `api` (`ogar serve`), porty na 127.0.0.1; API
wymaga tokenu z rolą (ADR-009), TLS włącza `api.tls_cert`/`api.tls_key`. Konfiguracja:
`config.yaml` + zmienne `OGAR_*` (sekrety tylko w środowisku). Lab: `docker-compose.lab.yml`
(Elasticsearch, Kibana, Filebeat, jednorazowe Zeek/Suricata/Arkime) i `lab/replay_pcap.sh`.
Paczkę do sieci izolowanej buduje `scripts/fetch_offline_bundle.sh`.
