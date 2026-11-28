# ADR-026: Odsiew alertów i incydenty zamiast grup jako jednostka triage'u

Status: przyjęty · Data: 2026-11-28 · Rozszerza: ADR-022 (kolejka alertów), ADR-023 (werdykt na
dwóch osiach), ADR-025 (tożsamość incydentu) · Weryfikacja: testy jednostkowe
(`tests/unit/test_alert_sieve.py`, `test_alert_queue.py`), test integracyjny zapytania z
godzinami na prawdziwym Elasticsearchu (`tests/integration/test_alert_hours_query.py`) i przegląd
na własnym serwerze w przeglądarce

## Kontekst

Zewnętrzna recenzja pilotażu (pięć hostów): 102 grupy alertów z jednego dnia; kolejka oceniła 3
grupy w 21 minut i ok. miliona tokenów wejściowych, a budżet to 20 grup na dobę. Niegroźny,
podpisany sterownik dostał werdykt „prawdziwy", bo werdykt liczy się jako „jakakolwiek hipoteza
potwierdzona", czyli „alert opisuje coś, co naprawdę się wydarzyło". Znacznik „powiązane: 19" nic
nie mówił. Zalecenie: deterministyczne pierwsze sito i łączenie grup w incydenty, model tylko dla
czołówki; etykieta „zdarzenie potwierdzone" zamiast „prawdziwy".

## Decyzja

### A. Pierwsze sito: dyspozycja każdej grupy, liczona przy synchronizacji, bez modelu

Każda `AlertGroup` dostaje `pretriage {disposition, score, reasons[{code, text, params}],
computed_at}` (właściwości JSON, bez migracji) i `hours_active`. To **nie jest werdykt**: `state`
zostaje `new`, `verdict` pusty, nic nie jest ukryte. Sito ustala tylko kolejność i to, czy kolejka
sama wyda na grupę misję z modelem. Liczy się je przy każdej synchronizacji (zmieniają się fakty,
emulacje i werdykty); grupa już oceniona zachowuje werdykt i dalej ma dyspozycję do wyświetlenia.

Reguły, pierwsza pasująca wygrywa:

1. `emulation`: wykonana akcja `emulation.run` tego środowiska na hoście grupy (nazwa albo adres
   przez inwentarz zasobów), z oknem `[start − 1 min, koniec + 5 min]` nakładającym się na
   `[first_seen, last_seen]` grupy. Powód podaje id akcji, technikę i test
   (`emulation/context.py::groups_emulation_context`).
2. `known_incident`: grupa jest w tym samym incydencie alertów (B) co grupa, która ma już werdykt
   w tej operacji, albo analityk ocenił incydent huntu (ADR-025) na tym hoście, w oknie
   nakładającym się na okno grupy. Grupa już oceniona nie jest sitem względem siebie.
3. `expected`: AKTYWNY fakt analityka z `explains_techniques` na encji grupy obejmuje KAŻDĄ
   technikę REGUŁY (`group.technique_ids`, z reguły SIEM, nie od modelu; `explaining_facts`, czyli
   `covers_all` / `technique_covered` z ADR-023). Grupa bez technik nigdy nie pasuje; fakt
   odwołany, zaproponowany, częściowy albo bez listy technik nie wyjaśnia. To wąskie rozluźnienie
   z ADR-023: dyspozycja, nie werdykt `explained`.
4. `recurring`: `count ≥ alerts.recurring_min_count` (20) ORAZ `hours_active ≥
   alerts.recurring_min_hours` (12), gdzie `hours_active` to liczba różnych godzin okna z alertem.
   Nieznane godziny (SIEM nie policzył) nigdy nie dają `recurring`.
5. `to_triage`: reszta.

**Wynik** (wyżej = wcześniej), jedna tabela stałych w `hunt/pretriage.py` z testem: waga
ważności (critical 100, high 70, medium 40, low 15, brak 25) + waga taktyki z lokalnego STIX dla
technik reguły (najwyższa z obecnych liczy się raz: credential-access, lateral-movement,
persistence, privilege-escalation, defense-evasion / stealth, command-and-control, exfiltration,
impact +20; execution, initial-access, collection +10; discovery, reconnaissance,
resource-development 0) + nowość (+15, gdy `first_seen` w ciągu 24 h od synchronizacji i `count ≤
5`) − 30 dla `recurring`. Początkowe-dostęp i zbieranie dostały +10 z własnej decyzji (specyfikacja
ich nie wymieniała).

**Zapytanie o godziny** jest osobnym zapytaniem, nie rozszerzeniem zapytania głównego:

```
FROM <cele> | WHERE <sygnatura> IS NOT NULL | EVAL hour = DATE_TRUNC(1 hour, @timestamp)
| STATS hours = COUNT_DISTINCT(hour) BY <sygnatura>, host.name[, source.ip] | LIMIT 10000
```

Powody: jeden wiersz na grupę (zapytanie główne rozbija wiersze po technikach reguły, a
dodanie godziny do `BY` pomnożyłoby je i ucinało po `LIMIT`); backend `memory` nie umie `EVAL` ani
`COUNT_DISTINCT`, a katalogu `backends/` nie zmieniamy; SIEM bez kubełkowania czasu kosztuje wtedy
tylko regułę `recurring`, nie całą synchronizację. Porażka to ostrzeżenie w `SyncResult.warnings`
(widoczne w CLI i w wyniku zadania), a poprzednia wartość `hours_active` zostaje. Wymaga ES|QL z
`DATE_TRUNC` (8.11+).

### B. Incydenty alertów: jedna misja na incydent, nie na regułę

Incydent alertów to zbiór grup jednej operacji o tej samej encji (nie `-`), których `first_seen`
zaczynają się w odstępie ≤ `alerts.incident_window_minutes` (10), łańcuchowo (porównanie z
poprzednim startem), całość nie dłuższa niż `alerts.incident_max_span_minutes` (60) od
najwcześniejszego startu i najwyżej `alerts.incident_max_groups` (12) grup; dalsze grupy
zaczynają nowy incydent. Grupa `recurring` nigdy nie wchodzi do incydentu ani go nie łączy:
zawsze jest incydentem jednoosobowym (inaczej skleiłaby wszystko na hoście).

`incident_id` to skrót encji, najwcześniejszego `first_seen` i posortowanych sygnatur członków.
Jest stabilny, dopóki skład się nie zmienia. **Gdy dołącza nowa grupa, id się zmienia** i nie
prowadzimy `previous_ids`: dołączająca grupa dostaje i tak `known_incident`, a powiązanie
misji z grupami niesie `mission_id`, nie id incydentu (id w audycie jest tym z chwili oceny).
Incydenty buduje się przy odczycie z zapisanych grup (jedna funkcja `build_incidents`), więc
API zawsze zgadza się z listą; synchronizacja zapisuje `incident_id` na grupach.

`triage_next` pracuje na incydentach: kolejność to incydenty o dyspozycji `to_triage` wg
najwyższego wyniku członka, przy remisie najnowszy `last_seen`; jedna misja na incydent. Dyspozycja
incydentu to `to_triage`, gdy czeka (`new`) jakakolwiek grupa `to_triage`, a inaczej dyspozycja
członka o najwyższym wyniku. Tekst misji (`hunt/alerts.py::alert_incident_input`) podaje encję,
okno, do 8 sygnatur (liczba, ważność, techniki reguły; najwyższy wynik pierwszy) i zadaje JEDNO
pytanie: czy opisana aktywność wydarzyła się na tym hoście w tym oknie. Hipoteza niesie sumę
technik reguł członków, najwyżej 6, taktyki o najwyższej wadze pierwsze (to samo, co `roles.py`
sprawdza z zamkniętą listą ADR-024: alert triage jest zwolniony z „jednej rodziny na hipotezę";
w `roles.py` nic się nie zmieniło, lista w tekście jest już okrojona do 6, bo intake sprawdza
w STIX tylko sześć id). Misja z jedną grupą dostaje dotychczasowy tekst per grupa.

Werdykt policzony przez `decide` (bez zmian) dostaje każda grupa incydentu, która czekała
(`new`) w przebiegu kolejki (`mission_id`, `verdict`, `verdict_reason`, `triaged_at`,
`incident_id`), z wierszem audytu `start` i `finish` na każdą grupę. Grupy z już istniejącym
werdyktem kolejka nie nadpisuje; ręczne „oceń cały incydent" ocenia wszystkie. Budżet
(`max_per_run`, `max_per_day`) liczy misje incydentów (różne `mission_id`).

Kolejka (`triage_next`, `alerts run-due`) pomija dyspozycje spoza `alerts.auto_dispositions`
(domyślnie `["to_triage"]`); pominięte grupy zostają `new` i są policzone w `QueueRun.sieved`.
Człowiek może ocenić KAŻDĄ grupę lub incydent ręcznie, bez względu na dyspozycję
(`triage_group` / `triage_incident`, przycisk „Oceń mimo to"). `_inheritable` (werdykty między
operacjami) działa per grupa jak dotąd.

### C. Etykiety: werdykt mówi, że zdarzenie wystąpiło, ocena mówi, czy ma znaczenie

Wartości zapisane (`true_positive`, `explained`, `false_positive`, `needs_review`) zostają;
zmieniają się etykiety wyświetlane (UI PL/EN, CLI, teksty w wejściach misji):
`true_positive` → „zdarzenie potwierdzone" / „event confirmed", `false_positive` → „zdarzenie
niepotwierdzone" / „event not confirmed", `explained` → „wyjaśnione", `needs_review` →
„nierozstrzygnięte" / „undecided". Obok werdyktu druga oś liczona przy odczycie: ocena
hipotez poparcia misji (`malicious` / `explained` / `unassessed`, ADR-023) i ocena analityka
incydentu ustaleń misji (ADR-025). Niegroźny sterownik czyta się więc „zdarzenie potwierdzone ·
nieocenione" do czasu oceny ustalenia, a po niej „zdarzenie potwierdzone · oczekiwane".

### D. API i UI

`GET .../alerts` zwraca dodatkowo `pretriage`, `hours_active`, `incident`, `assessment`, `review`
(`related` zostaje dla zgodności, UI go nie pokazuje); domyślna kolejność: czekające `to_triage`
wg wyniku, potem pozostałe dyspozycje, na końcu ocenione; filtr `disposition`. `.../alerts/counts`
dodaje `by_disposition`, `waiting`, `incidents {total, to_triage, sieved, triaged}` i `budget`.
Nowe `.../alerts/incidents`. Zadanie `alert_triage` przyjmuje `incident`. UI: widok grupowany wg
incydentów (rozwijane wiersze), segmenty „Do oceny / Odsiane / Ocenione / Wszystkie", powód
odsiania pod sygnaturą, „Oceń mimo to"; panel i baner pulpitu liczą incydenty do oceny. CLI:
`alerts list` z dyspozycją i wynikiem (`--disposition`), `alerts next` (= `triage`) na
incydentach, `alerts triage-incident`.

## Alternatywy odrzucone

- **Zmiana nazw zapisanych wartości werdyktu.** Wymagałaby migracji danych bez korzyści.
- **Rozszerzenie zapytania głównego o godziny.** Patrz wyżej.
- **Ukrywanie odsianych grup.** Sito jest podpowiedzią kolejki, nie filtrem: grupa zostaje `new`,
  widoczna z powodem.
- **Model decyduje, które grupy są tłem.** Powtarzalność i znane konteksty liczy kod (zasada 9).

## Konsekwencje

- Na pilotażu z 102 grupami do modelu trafia ok. tyle misji, ile jest incydentów do oceny, a
  tło, emulacje, grupy z faktem i dopiski do ocenionego incydentu nie kosztują tokenów.
- `expected` zależy od tego, kto zatwierdził fakt z `explains_techniques` (audyt, autor,
  termin ważności): atakujący wykonujący dokładnie wymienioną technikę z wymienionego hosta
  zostanie odłożony do „Odsianych" (nadal widoczny, z powodem), nie oceniony przez model.
- `recurring` nie jest dowodem niewinności (beacon też jest powtarzalny); dlatego tylko
  odkłada, a grupa przy nowych alertach z innego kontekstu nadal może być oceniona ręcznie.
- Id incydentu zmienia się przy dołączeniu grupy; kto potrzebuje śladu, szuka po `mission_id`.
