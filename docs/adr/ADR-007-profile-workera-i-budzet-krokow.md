# ADR-007: Profile workera i budżet kroków

Status: przyjęty (Etapy 1–2) · Data: 2026-11-25

## Kontekst
Specyfikacja przewiduje profile `host`, `network`, `cti`. Po dodaniu Arkime profil `network`
miałby 18 narzędzi — za dużo dla modeli ~27B (gorszy wybór narzędzia, dłuższy prompt).
Pierwsze przebiegi na gemma4:26b i Qwen 3.5 27B pokazały też, że worker po trafnym wyniku
narzędzia analitycznego „potwierdza" go własnymi zapytaniami, aż skończą mu się kroki, i nie
zapisuje findingu.

## Decyzja
- Cztery profile: `network` (logi Zeek/Suricata + analityka + pivot), `pcap` (Arkime: sesje,
  wartości unikalne, szczegóły, podgląd payloadu + pivot), `host`, `cti`. `pivot_community_id`
  jest w `network`, `pcap` i `host` — to most sieć ↔ host, więc sam sięga do Arkime.
  Każdy profil ma ≤ 14 narzędzi.
- Budżet kroków pilnuje program: każdy wynik narzędzia kończy się liczbą pozostałych kroków,
  a przy ≤ 3 — poleceniem zakończenia.
- Po wyczerpaniu kroków worker dostaje jedną krótką turę „wrap-up", w której ma tylko
  `record_finding`, `record_gap`, `record_lead`, `finish` i listę własnych obserwacji.
- Twardy limit intencji na hipotezę (`engine.max_intents_per_hypothesis`, domyślnie 2):
  po jego osiągnięciu `assign_intent` zwraca błąd z poleceniem rozstrzygnięcia hipotezy.
- Wynik narzędzia analitycznego zawiera przykłady (np. najdłuższe nazwy DNS), żeby nie trzeba
  było oglądać surowych danych.

## Konsekwencje
Planner wybiera między `network` a `pcap`; zadania wymagające obu robi pivot. Limit intencji
ucina długie dochodzenia — dalszy ciąg idzie jako `lead` lub nowa misja.
