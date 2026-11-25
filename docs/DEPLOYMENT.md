# Wdrożenie, zestaw wynośny i hardening

## Sieć izolowana

1. Na maszynie z internetem: `scripts/fetch_offline_bundle.sh` → `ogar-offline-bundle-<data>.tar`
   (bundel ATT&CK, wheelhouse, obrazy kontenerów, sumy kontrolne). To jedyne miejsce, w którym
   OGAR sięga do internetu.
2. W sieci izolowanej: `docker load -i images/*.tar`, zbuduj obraz z wheelhouse
   (`docker build --build-arg PIP_ARGS="--no-index --find-links /wheels" .`), skopiuj
   `config.example.yaml` → `config.yaml`.
3. `docker compose up -d`, `ogar db upgrade`, `ogar attack load attack/enterprise-attack.json`.
4. Klucz API Elastic z rolą tylko do odczytu na wskazane index patterns (wzór: `lab/make_api_key.sh`)
   w `OGAR_SIEM__ELASTIC__API_KEY`. Hasło Arkime w `OGAR_NETWORK__ARKIME__PASSWORD`.

W runtime OGAR łączy się wyłącznie z: Postgresem, SIEM-em, viewerem Arkime, endpointem LLM
oraz — tylko po zatwierdzeniu akcji — z GitLabem / Kibaną (space z allowlisty). Klienci HTTP
ignorują zmienne proxy środowiska. Test `tests/arch` pilnuje, że kod spoza `backends/`, `llm/`
i `actuator/` nie otwiera połączeń.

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
