# ADR-030: Hipoteza nie podmienia populacji zlecenia

Status: przyjęty · Data: 2026-11-29 · Rozszerza: ADR-011 · Weryfikacja: patrz changelog

## Kontekst

Ten sam brief kerberoastingu dał raz `supported` (ślad na winterfell), raz `refuted`, bo intake
wpisał w `hosts` dwa serwery członkowskie, a zapytania szukały tylko tam. Reguła z ADR-011
ignoruje listę hostów przy widoczności, gdy zlecenie tych hostów nie wymienia, ale nie wie,
czy zapytania objęły populację. Werdykt „odrzucone” odpowiada wtedy na węższe pytanie niż
zlecenie. Reguła o tropach tej samej techniki łapie tylko przypadek, w którym ślad już
zapisano gdzie indziej.

## Decyzja

### Lista hostów hipotezy

Pusta lista zostaje pusta: to całe środowisko. Niepusta lista może zawierać tylko hosty
wymienione w treści zlecenia. Hosty spoza zlecenia program usuwa. Gdy zlecenie wymienia
znane hosty (inwentarz albo `reporting_hosts` discovery) i podana lista jest ich podzbiorem,
program dopisuje brakujące. Misja alertu (`input_kind = alert`) nie jest rozszerzana: z
tekstu alertu usuwane są tylko hosty, których tam nie ma.

### Co przeszukano

Przy każdym werdykcie program dopisuje do uzasadnienia jedno zdanie wyliczone z udanych
zapytań intencji tej hipotezy. Zapytanie bez porównania `host.name` (także `KEEP` i
`STATS … BY`) przeszukało cały zakres. `==`, `=` , `:` i `IN` z literałami dają zbiór
hostów. Negacja, `LIKE` i wartość bez cudzysłowu są nieczytelne: program tego nie traktuje
jak przeszukania całości.

`refuted` pada, gdy populacja jest znana, a zapytania ograniczyły `host.name` do jej
części albo w sposób nieczytelny. Populacja to hosty hipotezy, a gdy ich nie ma i źródło
jest z rodziny endpoint — hosty inwentarza. Hipoteza sieciowa bez listy hostów tej kontroli
nie dostaje: filtr na hoście jest tam śladem przepływu, nie podmianą populacji. Zdanie
o przeszukanych hostach i tak trafia do uzasadnienia.

## Odrzucone

- **Zostawienie listy hostów tylko w prompcie.** Model i tak wpisuje podzbiór, a werdykt
  tego nie widzi.
- **Odmowa `refuted`, gdy którekolwiek zapytanie ma filtr na hoście.** Jedno zapytanie bez
  filtra znaczy, że zakres był przeszukany. Program nie ocenia, czy to zapytanie dotyczyło
  właściwych zdarzeń.
- **Zgadywanie hostów ze słów zlecenia, których nie ma w inwentarzu ani w discovery.**
  Dopisywane są tylko hosty, o których program wie, że są hostami, plus te, które podał
  wołający i które zlecenie wymienia.

## Konsekwencje

Hipoteza o kerberoastingu bez nazw hostów w zleceniu nie niesie listy dwóch serwerów.
`refuted` przy zapytaniu `host.name == "jeden-z-nich"` nie przechodzi, dopóki inwentarz ma
więcej hostów. Uzasadnienie werdyktu mówi, które hosty zapytania ograniczyły, albo że
filtra nie było.
