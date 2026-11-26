# ADR-011: Widoczność hostów i ścisła reguła „odrzucone"

Status: przyjęty (po Etapie 7) · Data: 2026-11-26 · Weryfikacja: **TEST** (lab do zrobienia)

## Kontekst

Reguła „brak widoczności ⇒ `inconclusive` + `gap`, nigdy `refuted`" modelowała wyłącznie sondy
sieciowe. W ostatnim huncie na labie hipoteza oparta na telemetrii endpointowej została
„odrzucona", choć agenci działali tylko na części hostów. Dwie dziury w
`HuntService._visibility_problem`:

1. hipoteza bez `traffic` pomijała całe sprawdzenie, więc hipoteza hostowa była zawsze
   odrzucalna;
2. planner mógł ominąć sprawdzenie sond także dla źródeł sieciowych, po prostu pomijając
   `traffic`.

## Decyzja

**Dane.** `DataSource` dostaje `reporting_hosts` (znormalizowane nazwy, posortowane, max 2000) i
`reporting_host_count` (prawdziwa liczba, może przekraczać limit). Discovery wypełnia je tylko
dla rodziny `endpoint` (agregacja `host.name` + `cardinality` w oknie operacji). Nowy węzeł env
`host_inventory` (jeden na operację, stały klucz `inventory`) trzyma hosty, które *powinny*
raportować; import: `ogar inventory import`. `Hypothesis.hosts` wskazuje konkretne hosty
(puste = całe środowisko). `Gap.missing` zyskuje wartość `host_coverage`. Nazwy hostów
normalizuje `normalise_host` (lowercase, pierwsza etykieta DNS, adresy IP bez zmian).

**Reguła.** Hipoteza może być `refuted` tylko wtedy, gdy widoczna jest **każda modelowana rodzina**
wśród jej źródeł danych (ścisłość: wszystkie, nie którakolwiek):

- brak źródeł danych → bez zmian (`data_source`);
- rodzina sieciowa (`zeek`, `suricata`): logika sond jak dotąd, ale **pominięte `traffic` =
  `any`** (dowolny kierunek, bez deszyfracji) — pominięcie nie wyłącza już sprawdzenia; sonda z
  kierunkiem `unknown` nigdy nie „widzi" (`sensor_visibility`);
- rodzina `endpoint`: `reporting` = suma `reporting_hosts` jej źródeł. Gdy `hosts` niepuste —
  każdy z nich musi być w `reporting`. Gdy puste — wymagany jest inwentarz operacji: brak
  inwentarza to problem; `inwentarz − reporting` niepuste to problem (`host_coverage`);
- rodzina `other`: niemodelowana, bez sprawdzenia;
- jeśli `reporting_host_count` przekracza zapisany limit, lista jest niekompletna: przechodzi
  wyłącznie dodatnie dopasowanie dla niepustego `hosts`; sprawdzenie całego środowiska jest
  problemem („too many hosts to verify coverage").

Gdy zawodzi kilka rodzin, komunikaty są łączone, a rodzaj luki to pierwszy zawodzący
(sieć przed endpointem). Przy `inconclusive` automatyczny `gap` ma `missing` zgodne z rodzajem
problemu; dla `host_coverage` `subject` to brakujące hosty (max 20). `EnvOverview` pokazuje
plannerowi linię `HOST COVERAGE: <dataset> 3/10 inventoried hosts (missing: …)` albo
`… N hosts reporting, inventory unknown`. Narzędzie `find_fields` z datasetem zlicza dokumenty z
wartością per pole (jedno zapytanie przez guard) i oznacza pola nigdy niewypełnione jako `EMPTY`;
przy odrzuceniu zapytania wraca do listy pól z adnotacją „population unknown".

## Konsekwencje

- Hipotezy endpointowe bez zaimportowanego inwentarza nie są odrzucalne — to zamierzone;
  analityk dostaje komunikat z poleceniem importu.
- Istniejące hunty sieciowe z pominiętym `traffic` wymagają znanego kierunku sondy
  (`ogar sensor` / atrybuty sondy), inaczej kończą jako `inconclusive`.
- Hipotezy z `hosts` w mission rerun zachowują listę hostów.
- Archiwum operacji niesie nowy węzeł bez zmian w kodzie (eksport grafu jest generyczny).

## Ograniczenia

- Pokrycie pochodzi z discovery w oknie **operacji**, nie w oknie konkretnej misji
  (hunt cykliczny z węższym oknem dziedziczy pokrycie z całej operacji).
- Pokrycie oznacza „host wysłał cokolwiek do tego datasetu", nie „agent zbiera wszystkie
  potrzebne zdarzenia".
- Rodzina `other` jest niemodelowana — hipotezy oparte wyłącznie na niej nie mają kontroli
  widoczności.
- Limit 2000 hostów na źródło; powyżej tego sprawdzenie całościowe jest niemożliwe.
- Inwentarz jest wprowadzany ręcznie; OGAR nie integruje się z CMDB.

## Uzupełnienie po ewaluacji na labie (2026-11-26)

Drugi pełny przebieg golden huntów na Qwen 3.5 27B pokazał dwa obejścia reguły — w obu model
zakończył hipotezę werdyktem `refuted`, choć widoczności nie było:

1. **Kierunek `any` wystarczał przy sondzie jednokierunkowej.** Hipoteza o Kerberoastingu
   (ruch do kontrolera domeny, czyli east-west) dostała `traffic.direction = any`, a sonda
   north-south „widziała" taki ruch. Teraz `any` znaczy „zachowanie może wystąpić w dowolnym
   kierunku", więc sondy przypięte do źródeł hipotezy muszą razem pokrywać **oba** kierunki
   (`sensors_see`).
2. **Zawężenie do hostów, które akurat raportują.** Przy pytaniu o całe środowisko (ruch boczny
   SMB) model wpisał w `hosts` tylko hosty z agentem i odrzucił hipotezę. Teraz lista `hosts`
   zawęża pytanie wyłącznie wtedy, gdy każdy z tych hostów jest wymieniony w treści zlecenia
   misji (`mission.input_text`, dopasowanie całego słowa); w przeciwnym razie hipoteza jest
   oceniana jak dotycząca całego środowiska (inwentarz).

Konsekwencja: hipoteza dopisana przez plannera dla hosta znalezionego w danych (a nie w zleceniu)
może skończyć się `supported` albo `inconclusive`, ale `refuted` tylko przy pełnym pokryciu
inwentarza. To celowo zachowawcze.

