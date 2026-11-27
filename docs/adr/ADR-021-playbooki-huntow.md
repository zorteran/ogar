# ADR-021: Playbooki huntów w formacie skilli

Status: przyjęty · Data: 2026-11-27 · Decyzja właściciela: „skille do agentów — można użyć,
a docelowo tworzyć swoje" · Weryfikacja: patrz changelog

## Kontekst

Worker dostawał tę samą ogólną ściągę niezależnie od tego, czy badał zrzut LSASS, czy
kerberoasting. Wiedza „co sprawdzić dla tej techniki w tych danych" była w głowie modelu, a model
27–35B ma jej mało i potrafi ją zmyślać: w pilotażu ok. 20% czasu szło na ręcznie pisany ES|QL,
a fałszywe trafienie w huncie negatywnym wynikło z błędnie użytej funkcji.

Rynek ma na to format: *Agent Skills* (katalog z `SKILL.md`: nagłówek YAML + treść). Elastic
publikuje własne skille (`elastic/agent-skills`), pisane jednak dla dużych modeli z dostępem do
powłoki — każą agentowi samemu wołać API klastra.

## Decyzja

- **Playbook = wiedza, nie wykonanie.** Plik `SKILL.md` w formacie skilli: kiedy stosować, czego
  szukać, gotowe argumenty narzędzia `find_events`, co potwierdza, co obala, typowe fałszywe
  alarmy, pułapki. Playbook niczego nie uruchamia; worker nadal używa narzędzi, a każde zapytanie
  przechodzi przez guard.
- **Dobiera program, nie model:** po technikach ATT&CK hipotezy (z dopasowaniem
  technika–podtechnika), po zestawach danych, które faktycznie istnieją, i po profilu intencji.
  Najwyżej dwa playbooki na intencję, deterministycznie uszeregowane.
- **Sprawdzanie w kodzie:** limit długości (2200 znaków treści, 4 bloki zapytań) — przekroczenie
  odrzuca playbook, nic nie jest po cichu obcinane; bloki zapytań muszą być poprawnymi argumentami
  narzędzia; identyfikatory technik są sprawdzane z lokalnym STIX (`ogar playbook check`); przed
  wstawieniem do promptu zapytanie z polem, którego w tym środowisku nie ma, jest pomijane
  z adnotacją.
- **Skąd:** biblioteka w pakiecie (`src/ogar/playbooks/library`) i katalog użytkownika
  (`playbooks.path`), który nadpisuje po nazwie. Nic nie jest pobierane w trakcie pracy; playbooki
  jadą w zestawie wynośnym razem z kodem.
- **Ślad:** które playbooki dostał worker, jest w zdarzeniach misji, we właściwościach intencji
  i w raporcie.
- Nagłówek jest zgodny ze standardem skilli (`name`, `description`, własne pola pod
  `metadata.ogar`), więc cudze skille można przenosić — jako treść, po przepisaniu sekcji zapytań
  na argumenty narzędzia.

## Alternatywy odrzucone

- **Uruchamianie skilli Elastica wprost.** Ich skrypty wołają API klastra bezpośrednio — ominęłyby
  guard, zakres operacji, ledger i dowody.
- **Model sam wybiera, który playbook doczytać.** Dodatkowe narzędzie i dodatkowa tura; mały model
  wybiera gorzej niż dopasowanie po technice i danych.
- **Wszystkie playbooki w prompcie systemowym.** Kontekst rośnie z każdą nową techniką, a model
  dostaje wiedzę o rzeczach, których nie bada.
- **Playbook zamiast narzędzi strukturalnych.** Narzędzie uniemożliwia napisanie złego zapytania;
  playbook mówi, którego narzędzia i z jakimi argumentami użyć. Potrzebne są oba.

## Konsekwencje

- Jakość huntu zaczyna zależeć od jakości playbooka: zły playbook systematycznie kieruje model
  w złą stronę. Dlatego zmiany w bibliotece trzeba mierzyć na golden huntach.
- Playbook jest w prompcie użytkownika (ok. 500 tokenów na sztukę) — przy dwóch playbookach
  prompt workera rośnie o ok. 1000 tokenów.
- Sprawdzenie pól odbywa się na poziomie źródła, nie zestawu danych: pole istniejące gdziekolwiek
  w źródle przepuszcza zapytanie także dla zestawu, w którym go nie ma.
- Hipoteza bez identyfikatora techniki nie dostaje żadnego playbooka.
