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
zablokowanego klastra, a planista i workerzy widzą go w opisie środowiska.

**Gdy ES|QL jest zablokowany, narzędzia przechodzą na `_search` (ADR-015).** Discovery sprawdza
na każdym zdalnym klastrze także drugą drogę (`search`: `ok`/`unknown`). Narzędzia strukturalne
workera (`find_events` i analityki) wybierają drogę same; model nie pisze zapytań DSL. Sterowanie:

```yaml
siem:                     # albo sources.<nazwa>.siem
  elastic:
    remote_query: auto    # auto (domyślnie) | esql | search
```

- `auto` — ES|QL, chyba że discovery (albo odmowa licencyjna w trakcie) mówi, że na docelowym
  zdalnym klastrze jest zablokowany;
- `search` — zawsze `_search` dla celów zdalnych (np. gdy nie chcesz czekać na pierwszą odmowę);
- `esql` — nigdy `_search`; dane leżące tylko na zablokowanym klastrze kończą jako luka.

Zapytania lokalne (bez `alias:`) zawsze idą przez ES|QL. Klucz API nie wymaga nowych uprawnień:
`_search` i `_resolve/cluster` działają z kluczem read-only; `_remote/info` i `_license` wymagają
`monitor` i OGAR ich nie potrzebuje. Hipotezy, których dane leżą tylko na klastrze bez żadnej
działającej drogi, nie mogą zostać `refuted` (luka `sensor_visibility`).

**Wiele sond naraz.** Widoczność opisuje się wzorcami:
`ogar sensor set -o <operacja> --name '*' --cluster 'sonda1?' --direction both --tls metadata`.
Skalę discovery i opisu środowiska można sprawdzić na labie: `lab/scale_remotes.sh 30`
(30 aliasów wskazujących na jedną sondę), `lab/scale_remotes.sh --remove`.

W runtime OGAR łączy się wyłącznie z: Postgresem, SIEM-em, viewerem Arkime, endpointem LLM
oraz — tylko po zatwierdzeniu akcji — z GitLabem / Kibaną (space z allowlisty). Klienci HTTP
ignorują zmienne proxy środowiska. Test `tests/arch` pilnuje, że kod spoza `backends/`, `llm/`
i `actuator/` nie otwiera połączeń.

## Laboratorium CCS: trzy sondy z różnymi danymi

`lab/setup_ccs.sh` (profil compose `ccs`) stawia trzy jednowęzłowe klastry-sondy
(`sonda-es`, `sonda02-es`, `sonda03-es`; porty administracyjne 9201-9203, po 512 MB sterty),
rejestruje je w klastrze głównym jako klastry zdalne `sonda01`, `sonda02`, `sonda03` i kopiuje do
każdego **inny** fragment danych z `filebeat-*` klastra głównego (`lab/ccs_copy.py`; dane głównego
klastra nie są zmieniane). Podział jest deterministyczny, `observer.name` to `sonda-lab-01/02/03`,
znaczniki czasu pozostają bez zmian. Skrypt jest idempotentny: każde uruchomienie odbudowuje dane
sond od zera, więc dokumenty się nie dublują.

| Sonda | Segment | Scenariusze widoczne tylko tam |
|---|---|---|
| `sonda01` | stacje robocze 10.10.1.0/24, resolver, zakres C2 203.0.113.0/24 | beacon HTTP 10.10.1.23 -> 203.0.113.7:80, tunelowanie DNS (`t.example-tunnel.test`), ruch emulacji |
| `sonda02` | DMZ: serwer WWW 10.10.1.25, srv-02 10.10.1.50 i ich peery z 192.0.2.0/24 | sondowanie portów z 192.0.2.211 i .233, sesje SSH admina z 192.0.2.200, zwykły ruch przychodzący HTTP/HTTPS |
| `sonda03` | oddział 10.10.3.0/24 (przemapowana kopia ruchu niegroźnego) | wyłącznie tło: przeglądanie WWW, zwykłe zapytania DNS (`example.test`), ruch przychodzący do serwera WWW; bez beaconu, tunelu, sond i SSH |

Dokumenty wg `event.dataset` (zmierzone na sondach po uruchomieniu skryptu):

| `event.dataset` | sonda01 | sonda02 | sonda03 |
|---|---:|---:|---:|
| `suricata.eve` | 2754 | 76 | 413 |
| `zeek.connection` | 481 | 27 | 43 |
| `zeek.dns` | 321 | 1 | 81 |
| `zeek.files` | 232 | 6 | 41 |
| `zeek.http` | 232 | 6 | 41 |
| `zeek.ssl` | 0 | 14 | 14 |
| `zeek.weird` | 0 | 1 | 0 |
| razem | 4020 | 131 | 633 |

Dlaczego `sonda03` jest przemapowaną kopią: w danych źródłowych jeden klient (10.10.1.23)
niesie wszystkie scenariusze, więc trzeciego segmentu bez scenariuszy nie da się wyciąć bez
zmiany adresów. Skrypt kopiuje niegroźny ruch z deterministyczną zamianą adresów
(10.10.1.23 -> 10.10.3.23, 10.10.1.1 -> 10.10.3.1, 10.10.1.25 -> 10.10.3.25) i przelicza
Community ID oraz adresy w surowym `event.original`.

Sprawdzone przez klaster główny kluczem tylko do odczytu
(`lab/make_api_key.sh 'filebeat-*,logs-*,sonda01:filebeat-*,sonda02:filebeat-*,sonda03:filebeat-*'`):
`_search` po `sonda*:filebeat-*` i ES|QL (licencja trial klastra głównego) zwracają te same
liczby, a adres 203.0.113.7 występuje wyłącznie na `sonda01` (1174 dokumenty, w których jest źródłem
lub celem, z tego 964 jako cel).

```bash
lab/setup_ccs.sh                        # wszystkie trzy sondy (powtórne uruchomienie nic nie dubluje)
lab/setup_ccs.sh --stop-sensor sonda02  # bez nazwy: sonda01
lab/setup_ccs.sh --start-sensor sonda02
lab/setup_ccs.sh --status               # wszystkie klastry zdalne
```

### Klaster pytający na licencji Basic (`ccs-basic`)

`lab/setup_ccs_basic.sh` (profil compose `ccs-basic`) uruchamia `centrala-basic-es`
(127.0.0.1:9210, 512 MB sterty, bez własnych danych, licencja **basic**) i rejestruje na nim
`sonda02` i `sonda03` jako klastry zdalne. Służy do testu przypadku klienta bez licencji
Enterprise/trial na klastrze pytającym: ES|QL przez klastry jest tam odrzucany ("A valid Enterprise
license is required to run ES|QL cross-cluster searches"), a `_search`, EQL, `_field_caps` i
`_resolve/cluster` działają. Sondy nie wymagają zmian ani restartu (ten sam model zaufania).
Klucz tylko do odczytu: `lab/make_api_key.sh --url http://127.0.0.1:9210 'sonda02:filebeat-*,sonda03:filebeat-*'`.
Nigdy nie uruchamiaj na nim triala. Koszt pamięci: ok. 1 GB RSS kontenera.

```bash
lab/setup_ccs_basic.sh           # start + rejestracja sonda02/sonda03 (idempotentne)
lab/setup_ccs_basic.sh --status  # typ licencji i klastry zdalne
lab/setup_ccs_basic.sh --down    # zatrzymanie i usunięcie tylko tego kontenera (wolumen zostaje)
```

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

## Przed pilotem w SOC-u

Lista kontrolna przed oddaniem instancji więcej niż jednej osobie.

1. **`api.auth` nie może być `none`.** W trybie `none` nie ma kont: każdy jest administratorem
   o nazwie `ui` (lub z nagłówka `X-Ogar-User`, którego nikt nie weryfikuje), cały audyt wskazuje
   na `ui`, a zasada dwóch par oczu (punkt 3) nie może działać. UI mówi o tym otwarcie: w górnym
   pasku i na ekranie „Akcje” widać stałe ostrzeżenie „bez logowania: każdy jest administratorem,
   audyt pokazuje „ui””, a serwer zapisuje WARNING przy starcie. `GET /api/session` zwraca
   `auth_mode`, `four_eyes` i `max_concurrent_missions`, więc to samo da się sprawdzić skryptem.
2. **Konta i tokeny** (polecenia `ogar user`, szczegóły w sekcji o logowaniu poniżej):
   - `ogar user create <nazwa> --role viewer|analyst|lead|admin` — konto do logowania w UI
     (hasło w ukrytym monicie albo `--password-stdin`); `ogar user passwd|disable|enable|role`,
     `ogar user list`;
   - `ogar user add <nazwa> --role …` — token API dla skryptu (widać go raz), `ogar user revoke`;
   - jedno konto na osobę; konta współdzielone zabijają sens audytu i zasady dwóch par oczu.
3. **`api.require_second_approver`** (domyślnie `true`). Wniosek o zapis (publikacja reguły,
   emulacja…) może ZATWIERDZIĆ tylko człowiek inny niż wnioskodawca; odrzucić własny wniosek
   (wycofać go) wolno. Wniosek zgłoszony przez agenta albo `system:*` zatwierdzi dowolny człowiek
   z rolą `lead`. Odmowa ma kod `self_approval` (409), wniosek zostaje w kolejce, a odmowa trafia
   do audytu (`action.approval_refused`). Przy `api.auth: none` zasada jest pomijana (jak wyżej).
   Polecenia `ogar action approve` używają nazwy użytkownika systemu operacyjnego, więc ta sama
   osoba nie zatwierdzi własnego wniosku także z CLI.
4. **`engine.max_concurrent_missions`** (domyślnie 2). Tyle misji ten proces prowadzi naraz
   (API, kolejka triage alertów); kolejne czekają ze statusem `queued` (w UI „w kolejce (pozycja
   N)”) i startują same, w kolejności zgłoszenia. Czat nie jest ograniczany. Dobór dla jednego
   lokalnego modelu: pięć misji naraz na jednym modelu trwało po 7–12 minut każda, a odpowiedź
   czatu 82 s, więc zacznij od 1–2, a podnoś tylko wtedy, gdy endpoint (vLLM) ma zapas
   przepustowości i mierzysz czas odpowiedzi czatu. Limit dotyczy procesu: `ogar mission run`
   w terminalu to osobny proces z własnym limitem 1. Po restarcie `ogar serve` misje `queued`
   uruchamiane z API startują ponownie, od najstarszej; misje triage alertów w kolejce są
   oznaczane jako przerwane, a ich grupa alertów wraca do `failed` (do ponownego triage).
   Zakłada to jeden `ogar serve` na bazę.
5. **Role są globalne.** `viewer`/`analyst`/`lead`/`admin` obowiązują we wszystkich operacjach
   naraz; nie ma jeszcze uprawnień per operacja. Kto ma rolę `analyst`, widzi i uruchamia misje
   w każdej operacji tej instancji. Jeśli zespoły mają się nie widzieć, postaw osobne instancje
   (i osobne bazy).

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

### Stała kolejka triage alertów

Dla operacji z oknem ruchomym (`scope.window_days`) i alertami w scope cron wywołuje synchronizację
grup alertów i triage w ramach budżetów (`alerts:` w `config.yaml`: `max_per_run`, `max_per_day`,
`min_severity`, `retriage_hours`, `enabled`). Bezpieczne przy nakładaniu się wywołań (lock per
operacja); OGAR tylko czyta alerty, niczego w SIEM nie zmienia:

```cron
*/30 * * * *  cd /opt/ogar && uv run ogar alerts run-due
```

## Logowanie: konta lokalne i LDAP / Active Directory (ADR-019)

```bash
uv run ogar user create anna --role analyst      # hasło w ukrytym monicie (min. 12 znaków)
uv run ogar user create breakglass --role admin  # konto awaryjne, gdy katalog nie działa
uv run ogar user passwd anna
uv run ogar user disable anna                    # kończy też jej sesje
uv run ogar user list
uv run ogar user add prometheus --role viewer    # token API dla automatyzacji (jak dotąd)
```

Role: `viewer` czyta, `analyst` prowadzi hunty i ocenia, `lead` zatwierdza akcje, `admin`
zarządza. Sesja trwa `api.session_hours` (domyślnie 12 h).

Katalog jest opcjonalny. Wiązanie bezpośrednie (gdy DN albo UPN wynika z nazwy):

```yaml
api:
  auth: token
  session_hours: 12
  ldap:
    url: ldaps://dc01.example.internal:636
    ca_file: /etc/ogar/ca.pem                      # CA, które podpisało certyfikat katalogu
    user_dn_template: "{username}@example.internal"   # AD (UPN); OpenLDAP: "uid={username},ou=people,dc=…"
    role_groups:
      analyst: ["CN=SOC,OU=Groups,DC=example,DC=internal"]
      lead:    ["CN=SOC-Leads,OU=Groups,DC=example,DC=internal"]
      admin:   ["CN=OGAR-Admins,OU=Groups,DC=example,DC=internal"]
```

Albo wyszukanie kontem serwisowym tylko do odczytu (hasło z `OGAR_API__LDAP__BIND_PASSWORD`):

```yaml
  ldap:
    url: ldaps://dc01.example.internal:636
    bind_dn: "CN=ogar-reader,OU=Service,DC=example,DC=internal"
    user_search_base: "OU=People,DC=example,DC=internal"
    user_filter: "(sAMAccountName={username})"
    role_groups: {analyst: ["CN=SOC,OU=Groups,DC=example,DC=internal"]}
```

- Konto lokalne o danej nazwie ma pierwszeństwo: katalog jest pytany tylko o nazwy bez konta
  lokalnego.
- Kto nie należy do żadnej zmapowanej grupy, nie wejdzie (komunikat mówi to wprost).
- `memberOf` nie zawiera grup zagnieżdżonych ani grupy podstawowej AD. W Active Directory ustaw
  `group_resolution: token_groups` — liczą się wtedy także one; grupę można podać jako DN albo
  jako SID (`S-1-5-21-…`).
- Las z kilkoma domenami: jeden katalog na domenę, wybierany po sufiksie nazwy logowania.
  Każdy musi wskazywać kontroler **tej** domeny (kontroler innej domeny przyjmie hasło, ale nie
  zna grup użytkownika). Grupę z innej domeny lasu mapuj przez SID.

  ```yaml
  api:
    ldap:                                   # nazwy bez sufiksu: tywin
      url: ldaps://dc01.example.internal:636
      user_dn_template: "{username}@example.internal"
      group_resolution: token_groups
      role_groups: {analyst: ["CN=SOC,OU=Groups,DC=example,DC=internal"]}
    ldap_realms:
      north.example.internal:               # nazwy z sufiksem: jon@north.example.internal
        url: ldaps://dc02.north.example.internal:636
        user_dn_template: "{username}@north.example.internal"
        group_resolution: token_groups
        role_groups:
          analyst: ["CN=SOC-North,OU=Groups,DC=north,DC=example,DC=internal"]
          lead: ["S-1-5-21-1111111111-2222222222-3333333333-1105"]   # grupa uniwersalna z domeny głównej
  ```
- Lab: `docker compose -f docker-compose.lab.yml --profile ldap up -d ldap` stawia OpenLDAP na
  `ldap://127.0.0.1:1389` z użytkownikami z `lab/ldap/seed.ldif` (wymaga `allow_insecure: true`).

## Inwentarz hostów z Active Directory (ADR-011)

Reguła „nie można uznać hipotezy za obaloną” (`refuted`) porównuje hosty, które **powinny** wysyłać
telemetrię endpointową (inwentarz), z tymi, które faktycznie ją wysyłają. W domenie Windows listę
maszyn trzyma Active Directory, więc OGAR potrafi zbudować inwentarz z obiektów `computer` zamiast z
ręcznego pliku.

```yaml
inventory:
  directories:                      # jeden wpis = jedna domena lasu
    - name: corp                    # etykieta: pochodzenie hosta w inwentarzu, --directory
      url: ldaps://dc01.corp.example.internal:636
      # ldap:// wymaga start_tls: true (albo, tylko w labie, allow_insecure: true)
      ca_file: /etc/ogar/ca-corp.pem
      timeout_s: 10
      bind_dn: "CN=svc-ogar-inventory,OU=Service,DC=corp,DC=example,DC=internal"
      base_dn: "DC=corp,DC=example,DC=internal"
      stale_days: 90                # starsze lastLogonTimestamp = „stale”, poza inwentarzem
    - name: north
      url: ldaps://dc02.north.example.internal:636
      bind_dn: "CN=svc-ogar-inventory,OU=Service,DC=north,DC=example,DC=internal"
      base_dn: "DC=north,DC=example,DC=internal"
```

- **Hasło** konta usługowego nie leży w pliku: `OGAR_INVENTORY__DIRECTORIES__0__BIND_PASSWORD`
  (numer = pozycja wpisu na liście, od 0; zmienna ma pierwszeństwo przed plikiem). Puste hasło jest
  odrzucane (anonimowy bind).
- **Uprawnienia konta:** wyłącznie odczyt obiektów `computer` pod `base_dn` (domyślnie może to każdy
  uwierzytelniony użytkownik domeny); żadnych praw zapisu ani grup uprzywilejowanych. OGAR niczego
  nie zapisuje w katalogu. Atrybuty: `name`, `dNSHostName`, `operatingSystem`,
  `userAccountControl`, `lastLogonTimestamp`, `primaryGroupID`, `whenCreated`. Wyszukiwanie jest
  stronicowane (500), z twardym limitem 20 000 komputerów na katalog (przy przekroczeniu wynik jest
  oznaczony `truncated`).
- **Uruchomienie:** `ogar inventory sync -o <operacja> [--directory corp ...]`, albo job
  `{"kind":"inventory_sync","directories":["corp"]}` (rola `lead`) z API / panelu zadań.
  `ogar inventory show` pokazuje potem pochodzenie hostów i kontrolery domeny.
- **Co trafia do inwentarza:** komputery włączone (bit 0x2 w `userAccountControl` wyzerowany) i
  aktywne (`lastLogonTimestamp` nie starszy niż `stale_days`; brak znacznika liczy się jako stale
  tylko dla konta wyłączonego). Wyłączone i stale są wypisane w wyniku, ale nie są hostami
  oczekiwanymi. Hosty z kilku katalogów scalane są po nazwie krótkiej (małe litery).
- **Awaria nie kurczy inwentarza:** katalog, którego nie dało się odczytać (lub którego lista
  została ucięta limitem), jest zgłaszany w wyniku, a jego hosty z poprzednich synchronizacji
  zostają. Hosty z ręcznego importu pliku (`ogar inventory import`) też zostają; synchronizacja
  zarządza tylko hostami o pochodzeniu katalogowym.
- **Efekty uboczne:** hosty trafiają też do zasobów (assets) środowiska z systemem operacyjnym, a
  dla kontrolerów domeny (bit 0x2000 albo `primaryGroupID` 516/521) powstaje *propozycja* faktu
  (`domain_controller`, status `proposed`) — nie jest kontekstem dla agentów, dopóki człowiek jej nie
  zaakceptuje (ADR-016). Propozycja nie powstaje, jeśli dla hosta jest już fakt tej roli (aktywny,
  zaproponowany, odrzucony lub unieważniony). Każda synchronizacja zostawia wiersz `inventory.sync`
  w `audit_log` (same liczby).
- **Lab / test przez tunel SSH:** `url: ldap://127.0.0.1:<port>` + `allow_insecure: true` (hasło
  konta usługowego przechodzi wtedy jawnym tekstem — tylko przez tunel lub w labie).

## Kopia zapasowa i odtwarzanie

Stan instancji to dwie rzeczy: baza PostgreSQL i katalog dowodów (`evidence.root`). Konfiguracja
i klucze API żyją poza nimi (plik + zmienne środowiskowe) i nie trafiają do kopii.

```bash
scripts/backup.sh /srv/backups --config config.yaml
# PostgreSQL w kontenerze: pg_dump musi być w wersji serwera
PG_DUMP="docker exec -i ogar-postgres-1 pg_dump" scripts/backup.sh /srv/backups
```

Powstaje katalog `ogar-backup-<czas UTC>/` z `db.dump` (format custom), `evidence.tar`
i `MANIFEST` (sumy sha256, rewizja schematu, liczby wierszy głównych tabel). Baza i dowody są
kopiowane po kolei, nie atomowo: najlepiej robić kopię, gdy nie biegnie żadna misja. Dowód
zapisany w trakcie zrzutu znajdzie się w archiwum bez wiersza w bazie — magazyn jest adresowany
treścią, więc to nieszkodliwe; liczby w `MANIFEST` mogą się wtedy różnić o kilka wierszy.

Odtwarzanie wyłącznie do **pustej** bazy i pustego katalogu (skrypt odmawia inaczej i niczego nie
kasuje):

```bash
scripts/restore.sh /srv/backups/ogar-backup-20261127T092036Z \
  --db-url postgresql://ogar:...@db:5432/ogar --evidence-root /srv/ogar/evidence
uv run ogar db upgrade        # kopia ze starszej wersji zostanie zmigrowana w przód
```

Skrypt sprawdza sumy z `MANIFEST` przed odtworzeniem. Tabela audytu wraca razem z wyzwalaczem
„tylko dopisywanie". Kopia zawiera wszystko, co instancja widziała (wyniki zapytań, PCAP-y
w dowodach) — obowiązuje ją klauzula najwyższa z użytych w operacjach.

## Metryki

`GET /metrics` zwraca metryki w formacie tekstowym Prometheusa. Tylko odczyt na żądanie — OGAR
niczego nigdzie nie wysyła. Dostęp jak do odczytu API: przy `api.auth: token` scraper potrzebuje
tokenu z rolą `viewer` (`ogar user add prometheus --role viewer`).

| Metryka | Znaczenie |
|---|---|
| `ogar_missions{status}` | misje wg stanu |
| `ogar_queries_total{backend,language,status}` | wiersze ledgera: każde zapytanie, które dotarło do guarda, wg wyniku (`rejected_*` = odrzucone) |
| `ogar_action_requests{status}` | akcje zapisu; `pending` = czekają na decyzję człowieka |
| `ogar_llm_calls_total{role}`, `ogar_llm_tokens_total{role,kind}`, `ogar_llm_seconds_total{role}` | użycie modelu wg roli; `kind`: `prompt`, `prompt_cached`, `completion` |
| `ogar_facts{status}` | fakty; `proposed` = czekają na analityka |
| `ogar_jobs{status}` | zadania uruchomione z UI, pamiętane przez ten proces |

Wartości są agregatami z bazy (poprawne po restarcie, takie same na każdej replice); etykiety nie
niosą nazw operacji, hostów ani treści zapytań.

## Kilka procesów naraz

Misję prowadzi jeden proces. Próba uruchomienia tej samej misji drugi raz (API i `ogar mission
resume`, dwie repliki API) kończy się komunikatem „mission … is already being run by another
process" i nie zmienia stanu misji. Blokada to blokada doradcza PostgreSQL trzymana na połączeniu:
znika razem z procesem, więc awaria nie zostawia misji zablokowanej. Decyzje o akcjach, pobieranie
intencji przez workery i hunty cykliczne były zabezpieczone wcześniej (blokady wierszy).
