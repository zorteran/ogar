# ADR-001: Stack technologiczny

Status: przyjęty (Etap 0) · Data: 2026-11-25

## Kontekst
System ma działać w sieci izolowanej, na wydzielonym sprzęcie, z lokalnymi modelami. Ekosystem
detection engineeringu (pySigma, `elastic/detection-rules`, narzędzia ATT&CK) jest w Pythonie.

## Decyzja
- Python 3.12, FastAPI, asyncio, SQLAlchemy 2 (async, asyncpg), Alembic, Pydantic v2.
- PostgreSQL 16 + pgvector; grafy jako tabele (ADR-003). Zdarzenia: `LISTEN/NOTIFY`, bez Redis.
- Evidence store: filesystem, content-addressed (sha256); MinIO później za tym samym interfejsem.
- Klient HTTP: `httpx` z `trust_env=False`. **Bez `elasticsearch-py`** — odstępstwo od wstępnej
  specyfikacji: własny cienki klient pozwala postawić allowlistę (metoda, ścieżka) w jednym
  miejscu i obsłużyć tym samym kodem Kibanę; używamy kilku endpointów, więc nic nie tracimy.
- Loader ATT&CK czyta STIX jako czysty JSON (bez `mitreattack-python`) — mniej zależności do
  przenoszenia przez air-gap.
- CLI: Typer. Narzędzia: uv, ruff, mypy --strict, pytest, import-linter, testcontainers.
- Frontend (od Etapu 1): Next.js static export + Tailwind, Cytoscape.js, SSE.
- Deploy: Docker Compose, porty na 127.0.0.1, `config.yaml` + `OGAR_*`.

## Konsekwencje
- Testy jednostkowe działają na SQLite (JSON zamiast JSONB), więc nie wymagają Dockera;
  zachowania specyficzne dla Postgresa (trigger audytu, JSONB) pokrywają testy `integration`.
- Bez LangChain i bez Redis: mniej ruchomych części, więcej własnego kodu w pętli agentowej.
