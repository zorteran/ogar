<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo.svg" width="420">
    <img src="docs/assets/logo-light.svg" alt="OGAR" width="300">
  </picture>
</p>

# OGAR

**Orkiestrator Grafowy Analiz i Reguł** — system wieloagentowy do threat huntingu, inżynierii
detekcji, analizy pokrycia ATT&CK i wsparcia DCO. Pracuje offline (air-gap), domyślnie tylko do
odczytu, na danych Elastic, Zeek/Suricata i Arkime.

Stan: **Etapy 0–7 zaimplementowane.** Co sprawdzono na labie z prawdziwym modelem, a co tylko
testami — w [changelogu](docs/CHANGELOG.md).

## Szybki start (lab)

```bash
uv sync
docker compose up -d postgres
docker compose -f docker-compose.lab.yml up -d
python3 lab/gen_sample_pcap.py lab/pcap/sample.pcap
scripts/demo_stage0.sh                        # fundament: guard, ledger, discovery
export OGAR_LLM__BASE_URL=http://<host>:8000/v1   # endpoint OpenAI-compatible w Twojej sieci
scripts/demo_stages.sh prepare                # dane labu + operacja demo-dco
scripts/demo_stages.sh 2                      # misja z alertu Suricaty -> Arkime -> proces
uv run ogar serve                             # UI: http://127.0.0.1:8787
```

Dokumentacja: [architektura](docs/ARCHITECTURE.md), [model danych](docs/DATA_MODEL.md),
[ADR-y](docs/adr/), [wdrożenie i hardening](docs/DEPLOYMENT.md), [changelog](docs/CHANGELOG.md). Zasady pracy w repo: [CLAUDE.md](CLAUDE.md).

OGAR nie prowadzi response — wykrywa, dokumentuje i rekomenduje.

## Licencja

[AGPL-3.0-or-later](LICENSE).
