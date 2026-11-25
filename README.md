# OGAR

**Orkiestrator Grafowy Analiz i Reguł** — system wieloagentowy do threat huntingu, inżynierii
detekcji, analizy pokrycia ATT&CK i wsparcia DCO. Pracuje offline (air-gap), domyślnie tylko do
odczytu, na danych Elastic, Zeek/Suricata i Arkime.

Stan: **Etap 0 — fundament bez LLM**. Co już działa: operacje z zakresem egzekwowanym kodem,
guard zapytań (polityka → zakres → budżet → pola → dry-run), query ledger, evidence store
(sha256), threat graph z lokalnego ATT&CK STIX, discovery → environment graph, backend Elastic
za interfejsem, lab z sondami.

## Szybki start (lab)

```bash
uv sync
docker compose up -d postgres
docker compose -f docker-compose.lab.yml up -d
python3 lab/gen_sample_pcap.py lab/pcap/sample.pcap
scripts/demo_stage0.sh
```

Dokumentacja: [architektura](docs/ARCHITECTURE.md), [model danych](docs/DATA_MODEL.md),
[ADR-y](docs/adr/), [changelog](docs/CHANGELOG.md). Zasady pracy w repo: [CLAUDE.md](CLAUDE.md).

OGAR nie prowadzi response — wykrywa, dokumentuje i rekomenduje.
