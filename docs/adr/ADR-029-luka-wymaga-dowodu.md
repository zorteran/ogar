# ADR-029: Luka wymaga wyniku discovery albo zapytania

Status: przyjęty · Data: 2026-11-29 · Rozszerza: `hunt` · Weryfikacja: patrz changelog

## Kontekst

Recenzja: 19 luk w 11 misjach, w tym „brak agenta Endpoint na kontrolerach" przy pokryciu 5/5
i spekulacyjne „brak 4625 na pozostałych kontrolerach". Tego samego dnia intake trzech
polowań na darmowym modelu zamknął hipotezę jako `inconclusive` z luką `data_source` i
zerem zapytań. Operacja nie miała ani jednego węzła `data_source`: discovery nie było
zaimportowane, a program przyjął zdanie modelu jako dowód, że telemetrii nie ma.

Jednorazowe odesłanie zgłoszenia („powtórz to samo wywołanie") nie jest dowodem. Drugie
takie samo zdanie przechodziło.

## Decyzja

Program odrzuca lukę, której nie potwierdza discovery albo wiersz księgi zapytań. Zdanie
modelu nie wystarcza. Luka widoczności sondy, którą program sam liczy przy werdykcie
`inconclusive`, zostaje: wynika z modelu sondy, nie ze zdania.

### Intake

`data_sources=[]` i `missing_telemetry` zapisują lukę tylko wtedy, gdy tekst nazywa zbiór
danych (`zeek.smb`, `endpoint.events.process`), którego discovery nie ma albo który ma
`doc_count` 0. Opis zdarzeń bez takiej nazwy jest odrzucany za każdym razem, nie raz.
Operacja bez żadnego węzła `data_source` to „discovery nie było uruchomione", nie „telemetrii
nie ma". Zbiór podany w `data_sources`, którego nie ma na liście, nadal jest błędem nazwy
(literówka), nie luką.

### `record_gap`

- `data_source`: ten sam warunek. Temat luki to nazwa zbioru, nie całe zdanie.
- `host_coverage`: temat musi nazywać hosta. Gdy discovery ma go na liście raportujących
  (`reporting_hosts` rodziny endpoint), luka odpada.
- `field`, `retention`, `other`: w księdze musi być zapytanie tej misji, a gdy luka jest
  zapisana z intencją, zapytanie tej intencji.
- `sensor_visibility`: bez dodatkowego warunku.

## Odrzucone

- **Zostawienie jednorazowego odesłania.** Powtórzone zdanie nie staje się wynikiem discovery.
- **Osobny rodzaj luki „discovery nie było".** Brak węzłów to brak wyniku, nie luka o
  telemetrii. Misja nie zamyka się wtedy werdyktem „danych nie ma".
- **Dłuższy akapit w prompcie zamiast bramki.** Prompt intake i worker dostaje jedno zdanie,
  które mówi, czego narzędzie wymaga. Odrzucenie jest w `HuntService`.

## Konsekwencje

Hipoteza o zbiorze, którego discovery nie wymienia, nadal jest wynikiem `inconclusive` z
luką. Hipoteza o zdarzeniach, które „na pewno nie są w danych", bez nazwy takiego zbioru
i bez zapytania, nie powstaje. Worker, który najpierw odpyta księgę, może zapisać lukę
`field` / `retention` / `other`. Host, który w discovery raportuje, nie dostaje luki
pokrycia.
