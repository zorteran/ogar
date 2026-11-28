# ADR-024: Technika ustalenia z zamkniętej listy, pokrycie liczy tylko ocenione ustalenia

Status: przyjęty · Data: 2026-11-28 · Rozszerza: ADR-016 (ocena ustaleń), ADR-023 (ocena
hipotezy) · Weryfikacja: testy jednostkowe (`tests/unit/test_finding_techniques.py`), brak próby na labie

## Kontekst

Zewnętrzny przegląd pilotażu: „techniki i pokrycie są błędne w obu kierunkach". Ustalenie o zdalnym
wykonaniu przez WMIC dostało T1021.003, T1021.002, T1569.002, T1110.001 i T1550.001, a nie T1047,
więc pokrycie pokazywało T1047 jako „nigdy nie hunted". T1003.004, T1021.002 i T1078 wyglądały na
potwierdzone bez dowodu tych technik, a hipotezę RDP (T1021.001) potwierdzono dowodem z WinRM.
Model dobierał ID techniki swobodnie; kod sprawdzał tylko, czy ID istnieje w lokalnym STIX.

## Decyzja

### 1. Technikę ustalenia wybiera kod z zamkniętej listy

`HuntService.record_finding` (więc każde wywołanie, nie tylko narzędzie agenta) liczy listę
dozwolonych ID z hipotezy ustalenia (przez jej intent) — `src/ogar/hunt/techniques.py`:

- własne `technique_ids` hipotezy, każde rozszerzone do rodziny w lokalnym STIX: rodzic i wszystkie
  niewycofane i nieprzestarzałe podtechniki tego rodzica (T1021 pozwala na T1021.006, T1110.003 na
  T1110 i rodzeństwo);
- techniki playbooków zapisanych dla intentu (`record_playbooks` zapisuje teraz także ich ID w
  `Intent.playbook_techniques`): rodziny wspólne z hipotezą są już objęte rozszerzeniem, pozostałe
  playbooki dodają dokładnie swoje ID (o ile bundle ma je jako żywe);
- w misji triage alertu hipoteza niesie techniki reguły alertu, więc lista wynika z nich.

ID spoza listy odrzuca `HuntError` (`TechniqueNotAllowed`) z listą (ID z nazwami, najwyżej 12,
hipoteza pierwsza) i instrukcją: wybierz z listy, a gdy dowód wskazuje inną technikę, zapisz
`record_lead` (nową hipotezę przetestuje planner), nie taguj. To twarda reguła, bez jednorazowego
ostrzeżenia: lista jest podana, więc mały model da radę. Ustalenie bez ID dostaje od kodu
`technique_ids` hipotezy, gdy ta ma jedną rodzinę; w pozostałych przypadkach zostaje bez techniki.
Hipoteza bez techniki dopuszcza ustalenia tylko bez techniki. Ustalenie bez hipotezy (ścieżki
legacy) zachowuje stare zachowanie.

Scalanie bliźniaków: suma ID technik nie wychodzi poza listę ustalenia, do którego scalamy.

Narzędzie `record_finding` dostaje listę przy budowie dla danego workera: jako `enum` w schemacie
JSON `technique_ids.items` (do 20 ID, więc model nie wyemituje nic innego; powyżej 20 tylko opis) i
jako linia `TECHNIQUES you may tag a finding with: ...` w wiadomości workera. Walidację robi
serwis niezależnie od schematu.

### 2. Odrzucone ID nie giną, ale nic nie znaczą

Gdy worker otrzyma odrzucenie, kontekst workera pamięta odrzucone ID; przy następnym zapisanym
ustaleniu, które ich już nie niesie, trafiają do `Finding.suggested_techniques` (tylko istnienie
w STIX). To wskazówka dla analityka: nigdy nie wchodzi do pokrycia, oceny ani faktów. Tak samo
trafiają tam ID, które scalanie bliźniaków odrzuciło. `record_lead` przyjmuje opcjonalne
`technique_id` (walidowane w STIX); planner widzi je przy leadzie. Hipotez nie tworzymy
automatycznie.

### 3. Pokrycie liczy tylko ustalenia ocenione przez analityka

Wynik huntu dla techniki (`CoverageRow.result`, liczony przy odczycie przez `hunt_result_for`):

| Wynik | Kiedy |
|---|---|
| `confirmed` | hipoteza `supported` ma ustalenie z tą techniką (lub jej rodziną), ocenione `confirmed` |
| `supported_unreviewed` | `supported`, ustalenia niosą technikę, żadne nieocenione na `confirmed`, jakieś jeszcze bez oceny |
| `supported_dismissed` | wszystkie ustalenia z techniką ocenione `false_positive` lub `benign` |
| `refuted`, `inconclusive`, `testing` | bez zmian; reguła wielu rodzin z `hunt_status_for` zostaje |

Kolejność „najlepszego" wyniku: confirmed > supported_unreviewed > supported_dismissed > refuted >
inconclusive > testing. Oceny pochodzą z `ReviewService.reviews_for` po `finding_match_key`, tak
jak w `assess`; `compute` dostaje `reviews=` (bez niego nic nie jest ocenione, więc nic nie jest
`confirmed`). UI liczy „Potwierdzone" tylko z `confirmed`, a `supported_unreviewed` pokazuje osobno
jako „Czeka na ocenę"; warstwa `hunts` Navigatora ma sześć stanów z osobnymi kolorami i legendą.

## Konsekwencje

- Błąd modelu „zły ID techniki" przestaje wpływać na pokrycie; „brak T1047 mimo WMIC" zamienia się
  w lead z techniką, który planner może zamienić w hipotezę.
- Ustalenia dostają technikę hipotezy, więc `finding_match_key` (techniki + encje) jest stabilniejszy
  między uruchomieniami.
- Ocena wymaga człowieka: bez przeglądu ustaleń pokrycie nie pokaże „potwierdzone". To zamierzone.
- Brak migracji: nowe pola (`Finding.suggested_techniques`, `Lead.technique_id`,
  `Intent.playbook_techniques`) są w JSON-owych props.
