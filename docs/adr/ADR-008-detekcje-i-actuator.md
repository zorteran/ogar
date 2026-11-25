# ADR-008: Detection engineering i actuator

Status: przyjęty (Etapy 2–3, 6) · Data: 2026-11-25

## Decyzja
- **LLM proponuje, program buduje i sprawdza.** `detection_engineer` ma dwa narzędzia:
  `propose_elastic_rule` (ES|QL lub EQL) i `propose_suricata_rule`. Handler narzędzia waliduje
  propozycję i w razie problemu zwraca błąd modelowi (retry): technique ID vs STIX, dry-run
  zapytania przez guard, backtest (reguła musi trafiać w obiekty z findingu), dla sygnatur —
  normalizacja (`alert`, własny `sid`/`rev`), `suricata -T`, replay PCAP ataku i baseline'u.
- Artefakty generuje program: TOML w formacie `elastic/detection-rules`, payload Kibany
  (zawsze `enabled: false`), Sigma (budowana ze struktury, walidowana i konwertowana przez
  pySigma), plik `.rules`, przewodnik triage z gotowymi pivotami i deep linkami, wynik backtestu.
  Wszystko trafia do evidence store; `detection_candidate` trzyma referencje sha256.
- **Actuator** to jedyna droga zapisu poza własną bazę. Żądanie akcji = wiersz `pending`;
  rodzaj akcji musi być zarejestrowany i wymieniony w `scope.allowed_actions` operacji;
  zatwierdza wyłącznie człowiek (w API: rola `lead`); wykonanie i wynik są audytowane.
  Rodzaje: `arkime.tag_sessions`, `arkime.hunt`, `repo.commit` (lokalne repo git — zestaw
  wynośny bez GitLaba), `gitlab.merge_request`, `gitlab.issue`, `kibana.rule_create`
  (tylko spaces z allowlisty), `emulation.run` (tylko hosty z allowlisty labu).
- Sygnatury Suricaty wychodzą wyłącznie jako zmiana w repozytorium reguł. Nie istnieje akcja
  wysyłająca cokolwiek na sondę ani akcja usuwająca/modyfikująca istniejące reguły.
- Etykiety lifecycle (Definicja wymagań → Budowa → Tuning → Opis obsługi → Przeniesienie na
  produkcję) są mapowane w konfiguracji; etap reguły i czasy przejść trzymamy w kandydacie.

## Ograniczenia
- Typy `threshold` / `new_terms` i KQL nie są generowane (brak dry-run KQL); równoważne reguły
  pisze się w ES|QL ze `STATS`.
- Weryfikacja emulacji działa dla reguł Elastic (zapytanie reguły w oknie testu). Dla sygnatur
  Suricaty weryfikacją jest replay PCAP.
- Executor GitLaba jest przetestowany na atrapie API, nie na żywym GitLabie.
