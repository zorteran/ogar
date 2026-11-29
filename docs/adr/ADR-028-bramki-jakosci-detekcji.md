# ADR-028: Bramki jakości kandydata detekcji

Status: przyjęty · Data: 2026-11-29 · Rozszerza: `detection` · Weryfikacja: patrz changelog

## Kontekst

Recenzja (kandydat `ef51b89e`): opis łączy dwa sygnały, zapytanie sprawdza jeden; warunek na
`rundll32.exe` i tekst `minidump` omija `comsvcs.dll,#24` i skopiowany plik; włączona reguła
wbudowana już podniosła alert na tym hoście, a kandydat o tym milczy. Z dokumentacji Elastic
(lab jest na 9.3): reguła ES|QL bez agregacji deduplikuje alerty tylko wtedy, gdy zapytanie
oddaje `_id`, `_index` i `_version`. Od 9.4 silnik dopisuje `_id` sam, ale `KEEP` albo `DROP`,
które to pole gubi, nadal otwiera nowy alert przy każdym uruchomieniu. Dopisek w prompcie tego
nie pilnuje.

## Decyzja

Cztery sprawdzenia liczy program w `ogar.detection.quality` i zapisuje na `Validation`. Plik
promptu inżyniera detekcji się nie zmienia. Przykład zapytania w wiadomości budowanej przez
kod ma `METADATA _id, _index, _version` i te pola w `KEEP`, bo bramka odrzuca kształt, którego
sama wymaga.

### 1. Nakładanie jest notatką

Źródło to graf operacji, nie nowe wywołanie API: włączone węzły `existing_rule` (discovery)
oraz grupy alertów `detection_engine` (synchronizacja kolejki). Reguła nachodzi, gdy dzieli
technikę z kandydatem albo technikę nadrzędną (`T1003` pokrywa `T1003.001`). Alert nachodzi,
gdy do tego dotyczy encji ustalenia (ta sama nazwa albo jedna jest domenową postacią drugiej).
Trafienie jest notatką (nazwa reguły, sygnatura, host, liczba). Brak zapisanych reguł i grup
jest sprawdzeniem „nie ma z czego liczyć", nie twierdzeniem „nakładania nie ma". Pusta lista
technik kandydata: sprawdzenie pominięte. Nakładanie nie oblewa kandydata: nowa reguła może
być potrzebna, analityk ma zobaczyć, co już strzela.

### 2. Opis ma testować to, co nazywa

Literał z opisu (plik z rozszerzeniem, gołe `.dmp` / `.exe` / `.dll` / `.ps1`, forma
`biblioteka.dll,#liczba`, wartość w cudzysłowie bez spacji) musi wystąpić w tekście zapytania.
Gdy opis łączy co najmniej dwie rodziny sygnału (`process`, `file`, `network`, `registry`,
`account`) spójnikiem `and` / `oraz` / `plus` / `together with` / `combined with` /
`along with` / `as well as`, zapytanie musi ograniczać pole każdej z nich (`WHERE` w ES|QL,
pole przed operatorem w EQL i KQL, filtry reguły progowej). Suricata dostaje tylko test
literałów. To heurystyka na tekście: potrafi się pomylić, dlatego po jednej poprawce kandydata
nie wyrzuca, tylko zostawia błąd na walidacji.

### 3. Warianty obejścia są polem schematu

`evasion_variants` jest wymagane na regule Elastic, progowej i Suricaty (jedna do ośmiu
niepustych pozycji). Pusty albo sam białe znaki odrzuca schemat narzędzia, zanim powstanie
kandydat. Liczba pozycji jest sprawdzeniem na walidacji, a treść ląduje w przewodniku triage
(„Sposoby obejścia" / „Bypass variants").

### 4. Deduplikacja alertu ES|QL

Reguła bez `STATS`: błąd, gdy `FROM` nie prosi o `_id`, `_index` i `_version`, albo późniejsze
`KEEP`, `DROP`, `RENAME` albo `EVAL` usuwa któreś z nich z wyniku. `KEEP *` zostawia je.
Reguła ze `STATS`: notatka, że `_id` dokumentu nie deduplikuje grupy i kolejne uruchomienie
może podnieść alert ponownie. EQL, próg i Suricata tej bramki nie dostają.

Błąd opisu i błąd deduplikacji wracają do modelu raz (`ToolError`). Drugie wywołanie z tym
samym błędem zapisuje kandydata ze statusem `draft` i `validation.ok` równym fałsz. Suchy
przebieg i backtest dalej są pierwsze: zapytanie, które nie trafia w encje ustalenia, nie
dostaje wykładu o jakości.

Atrapa SIEM w testach zna `_id`, `_index` i `_version`, gdy zapytanie o nie prosi. Bez tego
suchy przebieg odrzucałby regułę, którą Elasticsearch przyjmuje.

## Alternatywy odrzucone

- **Akapit w prompcie.** Model 27B i tak go skróci, a bramka nie ma śladu w walidacji.
- **Odrzucenie kandydata bez śladu.** Analityk ma widzieć oblaną bramkę, nie pustkę.
- **Oblewanie za samo nakładanie.** Pokrycie istniejącej reguły nie znaczy, że nowa jest zła.
- **`list_rules` z inżyniera detekcji.** Jedyna droga do backendu SIEM to `QueryService.run`.
  Reguły i grupy alertów są już w grafie po discovery i synchronizacji. Gdy ich nie ma,
  walidacja mówi, że nie sprawdziła, zamiast udawać brak pokrycia.
- **Wymaganie `METADATA _id` także dla `STATS`.** Dokumentacja wiąże deduplikację po `_id`
  z zapytaniem bez agregacji.

## Konsekwencje

Kandydat bez wariantów obejścia nie powstaje. Kandydat ES|QL bez tożsamości dokumentu albo
z opisem, który nazywa sygnał spoza zapytania, zostaje szkicem, a tekst błędu jest na
kandydacie. Notatka o nakładaniu jest pusta, dopóki operacja nie ma zaimportowanych reguł
albo zsynchronizowanych grup alertów. Na stosie 9.4 brak `METADATA` w zapisanym tekście
przestaje być konieczne, ale `KEEP` / `DROP` gubiące `_id` nadal jest błędem i bramka to łapie.
