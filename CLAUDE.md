# OGAR — instrukcje dla Claude Code

OGAR (Orkiestrator Grafowy Analiz i Reguł): system wieloagentowy do threat huntingu, detection
engineeringu, analizy pokrycia ATT&CK i wsparcia DCO. Dane: Elastic (SIEM), Zeek/Suricata, Arkime.
Stan: **Etapy 0–7 zaimplementowane**; co zweryfikowano na labie, a co tylko testami — patrz
`docs/CHANGELOG.md`.

## Komendy

```bash
uv sync                                   # środowisko (Python 3.12)
uv run ruff format . && uv run ruff check .   # format + lint
uv run mypy                               # mypy --strict na src/
uv run pytest                             # unit + contract (in-memory) + arch; bez Dockera
uv run pytest -m integration              # Postgres + Elasticsearch (testcontainers)
uv run ogar --help                        # CLI
docker compose up -d postgres             # baza runtime
docker compose -f docker-compose.lab.yml up -d    # lab: ES, Kibana, Filebeat
lab/replay_pcap.sh lab/pcap/sample.pcap [--arkime]   # PCAP przez Zeek/Suricata/Arkime
scripts/demo_stage0.sh                    # demo DoD Etapu 0 na labie
uv run ogar eval -o <operacja> [--repeat 2 --save-baseline | --tag negative]   # golden hunts + baseline
uv run ogar serve                         # API + UI (127.0.0.1:8787)
uv run pytest tests/unit/test_web_static.py   # UI bez builda: air-gap, brak innerHTML, tokeny, i18n PL/EN
python scripts/web_i18n_keys.py           # brakujące / nieużywane klucze i18n UI
```

Nowa migracja: zmień `src/ogar/db/models.py`, potem `alembic revision --autogenerate` przez
`ogar.db.migrate.alembic_config(url)` na prawdziwym Postgresie; przejrzyj wynik ręcznie.

## Zasady nienegocjowalne (egzekwowane kodem i testami — nie obchodź ich)

1. **Air-gap.** Zero połączeń z internetem w runtime, zero telemetrii. Pobieranie czegokolwiek
   wyłącznie w `scripts/fetch_offline_bundle.sh`. HTTP wolno otwierać tylko w `ogar.backends.*`
   (test `tests/arch`).
2. **LLM** przez OpenAI-compatible API, aliasy per rola; projektuj pod modele 27–35B: krótkie
   konteksty, mało narzędzi per profil, ścisłe JSON Schema, retry walidacji.
3. **Elastic-first, ale za interfejsem.** Kod Elastic tylko w `src/ogar/backends/elastic/`
   (import-linter). Każdy backend musi przejść `tests/contract/`.
4. **Sondy to źródło pierwszej klasy.** Nie zakładaj nazw indeksów/datasetów — discovery.
   Korelacja: Community ID, fallback 5-tuple + czas. Widoczność sondy to model: domyślnie
   `unknown`; brak widoczności ⇒ `inconclusive` + `gap`, nigdy `refuted`.
5. **Read-only domyślnie.** Zapisy tylko przez actuator z approval gate (od Etapu 2/3).
   Transport Elastic ma allowlistę (metoda, ścieżka) — nie poszerzaj jej o nic, co zapisuje.
6. **Zakres operacji jako kod.** Jedyna droga do backendu SIEM to
   `ogar.services.query.QueryService.run`. Nie wołaj `backend.execute/validate` skądinąd.
7. **Anty-halucynacje w kodzie:** technique ID vs lokalny STIX (`validate_technique_id`), pola
   vs `field_caps`, dry-run przed wykonaniem, finding bez łańcucha
   observation → ledger → evidence jest odrzucany przez store.
8. **Surowe wyniki nie trafiają do kontekstu LLM** — tylko `ResultSummary` + referencja sha256.
9. **Analityka deterministyczna w kodzie** (stacking, beaconing, DNS…), LLM tylko interpretuje.
10. **Luki telemetryczne (`gap`) to pełnoprawny wynik.**
11. **Język:** prompty wewnętrzne po angielsku, output dla użytkownika PL/EN z dyrektywy w kodzie.
12. **Klasyfikacja i audyt:** każdy obiekt ma `classification`; każda akcja człowieka i agenta
    ma wiersz w `audit_log` (append-only).

## Konwencje

- Kod, komentarze, prompty, komunikaty commitów: angielski. Dokumentacja w `docs/`: polski.
- `ruff` (format + lint), `mypy --strict`, `pytest` (asyncio auto). Conventional commits.
- Każde narzędzie agenta ma test jednostkowy; każdy agent — test na mock LLM (od Etapu 1).
- Prompty: `src/ogar/agents/prompts/<rola>.md`, fragmenty per backend w `prompts/backends/`.
- Klucze dedup, hashe zapytań, relacje strukturalne liczy program (`graphs/kinds.py`,
  `services/query.py`), nigdy LLM.
- Decyzje architektoniczne → nowy ADR w `docs/adr/`. Zmiany → `docs/CHANGELOG.md`.
- Praca etapami: po etapie testy zielone, changelog, demo-skrypt, commit — i od razu kolejny
  etap (właściciel zrezygnował z akceptacji między etapami 2026-11-25).

## Licencje

Inspiracją architektoniczną jest ARTEX (AGPL-3.0). **Nie kopiuj z niego kodu ani promptów** —
przenosimy wyłącznie idee; wszystko piszemy od zera.

## Mapa kodu

Tabela pakietów jest w `docs/ARCHITECTURE.md` §2. Najważniejsze wejścia:
`services/query.py` (guard SIEM) · `services/network.py` (guard Arkime) · `hunt/service.py`
(inwarianty hunt graph) · `agents/loop.py` + `agents/roles.py` + `agents/engine.py` ·
`actuator/service.py` (approval gate) · `cli/main.py`.

## Praca z LLM przy testach

Testy jednostkowe używają `ScriptedLLM` (`tests/helpers.py::scripted_team` gra wszystkie role).
Do prób na prawdziwym modelu: `OGAR_CONFIG=lab/config.lab.yaml` i `OGAR_LLM__BASE_URL=...`
(endpoint OpenAI-compatible w sieci właściciela; nigdy API chmurowe).
