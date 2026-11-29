# ADR-031: Zbiór endpointu nie jest brakującą sondą

Status: przyjęty · Data: 2026-11-29 · Rozszerza: ADR-011, ADR-029 · Weryfikacja: patrz changelog

## Kontekst

W H3 recenzji hipoteza wskazała `endpoint.events.network`. Rodzina to endpoint, hosty
raportowały 5/5, więc `_visibility_problem` niczego nie blokowało i `refuted` przeszłoby
przez kod. Model zapisał lukę zamiast odrzucenia. ADR-029 odrzuca lukę `data_source`, gdy
nazwany zbiór ma dokumenty, i lukę `host_coverage`, gdy host jest na liście raportujących.
Luka `sensor_visibility` od wołającego zostawała wolna: program sam zapisuje ten rodzaj,
gdy sonda sieciowa nie widzi ruchu, i wołający mógł zapisać to samo. Dla zbioru endpointu
„to samo" nie istnieje. Widoczność liczy pokrycie hostów, nie sondę.

## Decyzja

Wołający nie zapisuje luki `sensor_visibility`, gdy temat albo opis nazywa zbiór rodziny
`endpoint`, który discovery już ma. To samo, gdy luka jest zapisana z intencją, a hipoteza
tej intencji ma wyłącznie źródła tej rodziny. Komunikat odsyła do pokrycia hostów.

Program nadal sam zapisuje `sensor_visibility` przy werdykcie `inconclusive`, gdy model
sondy mówi, że ruchu nie widać. Ta ścieżka nie idzie przez `record_gap`.

Gdy widoczność hipotezy jest kompletna i hipoteza nazywa zbiór endpointu, pierwsze
`inconclusive` wraca do planera (`ConclusionChallenge`). Powtórzenie jest przyjmowane i
nie zapisuje luki. Zamknięcie silnikiem po wyczerpaniu budżetu woła werdykt bez tego
odesłania, więc hipoteza nadal da się zamknąć.

## Odrzucone

- **Odmowa każdego `inconclusive` przy pełnej widoczności.** Pytanie bywa nierozstrzygnięte
  mimo obecnej telemetrii. Jedno odesłanie, potem werdykt wołającego.
- **Traktowanie hipotezy mieszanej (endpoint i sieć) jak samej endpointowej.** Luka sondy
  przy takiej hipotezie nadal stoi, dopóki tekst nie nazywa zbioru endpointu.
- **Dłuższy akapit w prompcie zamiast bramki.** Planner i worker dostają po jednym zdaniu.
  Odrzucenie jest w `HuntService`.

## Konsekwencje

Hipoteza o zbiorze endpointu, którego hosty raportują, nie dostaje luki „brak sondy" ani
od workera, ani przy pierwszym zamknięciu jako nierozstrzygnięta. `refuted` nadal wymaga
obserwacji i przeszukania populacji. Luka sondy przy hipotezie sieciowej zostaje.
