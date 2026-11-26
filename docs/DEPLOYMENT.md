# Wdrożenie, zestaw wynośny i hardening

## Sieć izolowana

1. Na maszynie z internetem: `scripts/fetch_offline_bundle.sh [--platform linux/amd64] [--out DIR]`
   → `var/offline-bundle/` oraz `var/offline-bundle.tar` (ok. 2 GB). To jedyne miejsce, w którym
   OGAR sięga do internetu. Zawartość: `attack/enterprise-attack.json` (ATT&CK STIX),
   `wheels/` (wheelhouse cp312 + koło `ogar` + `hatchling`), `images/*.tar` (obrazy kontenerów
   + `IMAGES.txt` z tagiem, platformą i digestem), `requirements.txt`, `verify.sh`, `SHA256SUMS`.
   Wheelhouse i obrazy powstają dla **platformy docelowej** (domyślnie `linux/amd64`, także na
   Macu arm64; do zapisu obrazów dla innej platformy niż hosta potrzebny jest Docker z magazynem
   obrazów containerd). Obsługiwane: `linux/amd64`, `linux/arm64`. Pip wylicza markery
   środowiskowe na maszynie budującej — lockfile ma tylko markery win32/emscripten/PyPy, więc
   wynik jest taki sam dla Linuksa; mimo to po zbudowaniu warto wykonać krok 3 na próbce.
2. Przenieś archiwum, rozpakuj (`tar -xf ogar-offline-bundle...tar`) i sprawdź integralność:
   `./offline-bundle/verify.sh` (SHA256 każdego pliku + brak plików spoza `SHA256SUMS`;
   zwraca kod ≠ 0 przy błędzie).
3. Instalacja bez sieci:
   - obrazy: `for f in offline-bundle/images/*.tar; do docker load -i "$f"; done`;
   - obraz OGAR z wheelhouse:
     `docker build --build-context wheels=offline-bundle/wheels --build-arg PIP_ARGS="--no-index --find-links /wheels" -t ogar .`
     (albo bez Dockera: `pip install --no-index --find-links offline-bundle/wheels ogar`);
   - `config.example.yaml` → `config.yaml`.
4. `docker compose up -d`, `ogar db upgrade`, `ogar attack load offline-bundle/attack/enterprise-attack.json`.
5. Klucz API Elastic z rolą tylko do odczytu na wskazane index patterns (wzór: `lab/make_api_key.sh`)
   w `OGAR_SIEM__ELASTIC__API_KEY`. Hasło Arkime w `OGAR_NETWORK__ARKIME__PASSWORD`.

## Wiele źródeł i środowisk (ADR-013)

Domyślnie jedno źródło o nazwie `default` powstaje z `siem:` i `network:` na górze pliku —
dotychczasowe pliki i zmienne (`OGAR_SIEM__ELASTIC__API_KEY`, `OGAR_NETWORK__ARKIME__PASSWORD`)
działają bez zmian. Kolejne połączenia dopisuje się w `sources:`, a zestawy źródeł w
`environments:`:

```yaml
sources:
  central: {siem: {backend: elastic, elastic: {url: "https://es-central:9200", kibana_url: "https://kibana:5601"}},
            network: {backend: arkime, arkime: {url: "https://arkime:8005", auth: digest, username: ogar-ro}}}
  sonda07: {siem: {backend: elastic, elastic: {url: "https://es-sonda07:9200", ca_path: /etc/ogar/ca.pem}}}
environments:
  prod: {sources: [central, sonda07], primary: central}   # primary domyślnie pierwsze z listy
environment: prod            # środowisko domyślne (CLI); inne wybiera `--env`
```

- Nazwa źródła: `^[a-z][a-z0-9_-]{0,31}$`. Środowisko musi wskazywać istniejące źródła, a
  `primary` musi być jego członkiem — inaczej konfiguracja nie załaduje się.
- Top-level `siem:`/`network:` mogą współistnieć z `sources:` — wtedy są źródłem `default`
  (nie wolno jednocześnie definiować `sources.default`). Bez `environments:` jest jedno
  środowisko `environment` ze wszystkimi źródłami, głównym jest `default` albo pierwsze
  alfabetycznie; przy kilku źródłach zadeklaruj `environments:` jawnie.
- **Sekrety per źródło** — zmienna `OGAR_SOURCES__<NAZWA>__SIEM__ELASTIC__API_KEY` (podwójne
  podkreślniki rozdzielają poziomy; wielkość liter w nazwie jest bez znaczenia, nazwa źródła
  w YAML jest małymi literami), np. `OGAR_SOURCES__SONDA07__SIEM__ELASTIC__API_KEY` i
  `OGAR_SOURCES__CENTRAL__NETWORK__ARKIME__PASSWORD`. Nazwa z myślnikiem nie da się zapisać
  jako zmienna powłoki — dla źródeł z sekretami używaj podkreślników. Zmienna dla źródła, którego
  nie ma w pliku (literówka), kończy ładowanie błędem, zamiast po cichu tworzyć źródło z
  adresem domyślnym.
- Operacja: `ogar operation create -i <wzorzec> [--source-index <źródło>=<wzorzec>]... [--env
  <środowisko>]`. `-i` dotyczy źródła głównego środowiska; kolejne źródła podaje się powtarzalnym
  `--source-index`. `ogar operation show|list` wypisują środowisko i wzorce per źródło.
  Zapytania: `ogar query --source <źródło>` (domyślnie główne). `ogar discover` obejmuje
  wszystkie źródła zakresu operacji.
- Instancja buduje backend dla każdego źródła każdego skonfigurowanego środowiska i zamyka je
  przy zamknięciu. Operacja środowiska, którego ta instancja nie zna, dostaje `rejected_scope`.
- `GET /api/environments` zwraca nazwy środowisk, źródła z rodzajem backendu, flagą `primary`
  i informacją o Arkime — nigdy adresów ani kluczy.

**ES|QL przez klastry zdalne (CCS) a licencja.** Zmierzone na Elasticsearch 9.3.0: gdy
klaster *odpytujący* ma licencję Basic, ES|QL z `alias:indeks` jest odrzucany już w dry-runie
(„A valid Enterprise license is required to run ES|QL cross-cluster searches”), choć `_search`
i EQL przez klastry działają; gdy klaster odpytujący ma licencję trial/Enterprise, a zdalny
tylko Basic, ES|QL działa. Dokumentacja Elastica wymaga Enterprise po obu stronach; Platinum nie
był testowany. `ogar discover` sprawdza każdy połączony zdalny klaster jednym dry-runem
(`FROM alias:wzorzec | LIMIT 0`, bez pobierania danych) i zapisuje wynik na węźle `RemoteCluster`
(`esql`: `ok`/`blocked`/`unknown`, `esql_reason`), wypisuje ostrzeżenie dla każdego
zablokowanego klastra, a planista i workerzy widzą go w linii `CLUSTERS:`. Hipotezy, których
dane leżą tylko na zablokowanym klastrze, nie mogą zostać `refuted` (luka `sensor_visibility`).

W runtime OGAR łączy się wyłącznie z: Postgresem, SIEM-em, viewerem Arkime, endpointem LLM
oraz — tylko po zatwierdzeniu akcji — z GitLabem / Kibaną (space z allowlisty). Klienci HTTP
ignorują zmienne proxy środowiska. Test `tests/arch` pilnuje, że kod spoza `backends/`, `llm/`
i `actuator/` nie otwiera połączeń.

## TLS do Elasticsearch / OpenSearch

Opcje `siem.elastic.*` i `siem.opensearch.*` (te same pola): `url: https://...`, `ca_path`
(plik PEM z CA, które podpisało certyfikat serwera) i `verify_tls` (domyślnie `true`).
Zweryfikowane na prawdziwym Elasticsearch 9.3.0 z włączonym `xpack.security.http.ssl`
(`tests/integration/test_tls.py`, `uv run pytest -m integration -k tls`):

- `ca_path` = CA serwera, `verify_tls: true` — field caps, discovery i zapytanie ES|QL działają,
  także z kluczem API tylko do odczytu.
- brak `ca_path` (zaufanie systemowe) albo `ca_path` z obcym CA — połączenie odrzucone
  (`CERTIFICATE_VERIFY_FAILED`), czyli fail-closed.
- nazwa hosta spoza SAN certyfikatu (np. IP przy certyfikacie na `localhost`) — odrzucone;
  w `url` używaj nazwy, która jest w SAN.
- `verify_tls: false` — działa, ale przy tworzeniu klienta OGAR loguje ostrzeżenie
  `TLS certificate verification is DISABLED`. Nie używaj poza labem.

`ca_path` zastępuje (nie uzupełnia) zaufanie systemowe. Klucze i certyfikaty trzymaj poza
repozytorium. Ta sama para opcji jest przekazywana do klienta httpx dla Kibany, GitLaba i Arkime
(odczytane w kodzie; nie uruchamiane z prawdziwym TLS). Klient LLM nie ma opcji TLS.

## Zestaw wynośny

Ten sam `docker-compose.yml` na wydzielonym sprzęcie + lokalny model za endpointem
OpenAI-compatible (`llm.base_url`). Bez GitLaba reguły trafiają do lokalnego repozytorium git
(`detection.repo_path`, akcja `repo.commit`). Bez modelu embeddingów pamięć huntów działa
leksykalnie. Po powrocie:

```bash
ogar operation export -o <operacja> --out operacja.tar.gz     # na zestawie
ogar operation import operacja.tar.gz                         # na instancji macierzystej
```

Oba polecenia wypisują `digest` — identyczny po obu stronach oznacza import bez strat. Import
jest idempotentny i weryfikuje sumy kontrolne przed zapisem.

## Hardening

- **Sieć:** `api.host` domyślnie 127.0.0.1; compose publikuje porty tylko na pętli zwrotnej.
  Dostęp zdalny przez reverse proxy z TLS albo `api.tls_cert`/`api.tls_key`.
- **Uwierzytelnianie:** `api.auth: token` (domyślnie). Tokeny: `ogar user add <nazwa> --role
  viewer|analyst|lead|admin` (token widać raz; w bazie tylko SHA-256), `ogar user revoke`.
  `api.auth: none` tylko na pętli zwrotnej — `ogar serve` odmawia startu inaczej.
- **Sekrety:** wyłącznie zmienne środowiska `OGAR_*` (lub mechanizm sekretów orkiestratora);
  nie w `config.yaml`. Pola sekretne nie pojawiają się w logach ani `repr`.
- **Zapis:** osobny klucz Kibany tylko dla spaces z allowlisty
  (`OGAR_DETECTION__KIBANA_WRITE_API_KEY`); token GitLaba z uprawnieniem do jednego projektu.
  Klucz odczytu SIEM nie powinien mieć żadnych uprawnień zapisu — to trzecia warstwa ochrony.
- **Audyt:** `audit_log` jest append-only (trigger). Kontu aplikacji w Postgresie nie nadawaj
  uprawnień właściciela tabeli na produkcji.
- **Nagłówki:** API ustawia CSP (`default-src 'self'`), `X-Frame-Options: DENY`, `nosniff`.
  UI nie ładuje niczego z zewnątrz.
- **Emulacja:** `emulation.hosts` puste = emulacja niemożliwa. Na instancjach produkcyjnych
  zostaw puste.

## Hunty cykliczne

`docker compose --profile scheduler up -d` albo cron/timer wołający `ogar schedule run-due`.
