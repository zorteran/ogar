# ADR-022: Triage alertów jako stała kolejka

Status: przyjęty · Data: 2026-11-27 · Weryfikacja: patrz changelog

## Kontekst

Triage alertu (`mission from-alert`) dał w pilotażu na prawdziwej telemetrii poprawne, oparte na
dowodach werdykty, ale trzeba go było uruchamiać ręcznie, po jednej sygnaturze, z wiersza poleceń.
Analityk pierwszej linii nie pracuje na sygnaturach, tylko na kolejce: „co nowego i co z tym".

## Decyzja

- **Grupa alertów** = jedna sygnatura na jednym hoście (alert sieciowy bez hosta: adres
  źródłowy). Grupy liczy program jednym zapytaniem grupującym na każde pole sygnatury w zakresie
  operacji; klucz grupy, liczniki i czasy są dziełem kodu, nie modelu.
- **Stany:** `new` → `triaging` → `triaged` (albo `failed`). Grupa wraca do `new` tylko wtedy,
  gdy przyszły nowsze alerty **i** minął okres karencji (domyślnie 24 h) — hałaśliwa reguła nie
  może zjeść budżetu.
- **Triage** jednej grupy to zwykła misja zbudowana z faktów o alertach tego hosta; werdykt grupy
  wyznacza kod z werdyktów hipotez: jakakolwiek „potwierdzona" → `true_positive`; wszystkie
  „odrzucone" → `false_positive`; reszta (nierozstrzygnięte, mieszane, błąd) → `needs_review`.
- **Kolejka z budżetem:** po kolei od najwyższej ważności, najwyżej `alerts.max_per_run` grup na
  przebieg i `alerts.max_per_day` na dobę, zawsze jedna misja naraz. Uruchamiana z UI, z CLI albo
  z crona (`ogar alerts run-due`), z blokadą na operację, żeby dwa przebiegi nie wzięły tej samej
  kolejki.
- **Tylko odczyt.** OGAR nie zmienia statusu alertu w SIEM-ie, nie zamyka go i niczego nie
  wycisza. Werdykt jest w OGAR-ze, z odnośnikiem do misji i dowodów; decyzję w Kibanie podejmuje
  człowiek.

## Alternatywy odrzucone

- **Misja na każdy pojedynczy alert.** Szesnaście alertów tej samej reguły na trzech hostach to
  trzy pytania, nie szesnaście.
- **Grupowanie samą sygnaturą.** Ta sama reguła na kontrolerze domeny i na stacji to różne sprawy.
- **Zamykanie alertów w Kibanie po werdykcie „fałszywy".** Zapis do systemu analityków na podstawie
  oceny modelu; sprzeczne z zasadą tylko-odczyt i z tym, że werdykt bywa błędny.
- **Triage bez budżetu, „wszystko, co przyszło".** Jedna źle dostrojona reguła zajęłaby model na
  cały dzień.
- **Demon nasłuchujący alertów.** Cron i blokada robią to samo bez nowego procesu do pilnowania.

## Konsekwencje

- Werdykt `true_positive` znaczy „hipoteza, że alert jest prawdziwy, została potwierdzona
  danymi" — z tym samym zastrzeżeniem co w ADR-016: potwierdzona aktywność administratora też
  tak wygląda, dopóki nie ma o niej faktu.
- Opóźnienie triage'u to okres crona plus czas misji (ok. 2 minut na grupę na modelu 27B).
- Alert, który pojawia się w grupie już ocenionej, nie jest oceniany ponownie przed końcem karencji.

## Uzupełnienie: kolejność, dziedziczenie werdyktu, grupy powiązane

- **Kolejność listy** (endpoint `/alerts` i kolejka `triage_next` — ta sama funkcja): najpierw
  stan `new` / `failed`, potem ważność (critical > high > medium > low > info > brak), potem
  `last_seen` malejąco. Limit stosuje się po posortowaniu.
- **Dziedziczenie werdyktu między operacjami jednego środowiska.** Przy synchronizacji nowa grupa
  (ten sam rodzaj, sygnatura i encja) bierze werdykt grupy `triaged` z innej operacji tego samego
  środowiska, jeśli jej `triaged_last_seen` jest nie starszy niż `last_seen` nowej grupy (od tamtego
  werdyktu nie przyszły nowe alerty). Grupa dostaje `state=triaged`, ten sam werdykt i powód oraz
  `inherited_from {operation, mission_id, triaged_at}`. Dziedziczenie nie kosztuje budżetu
  (`_day_used` pomija takie grupy). Nowe alerty po werdykcie → grupa zostaje `new`; ponowny triage
  albo ponowne otwarcie zeruje `inherited_from`.
- **Ten sam incydent, kilka reguł.** Grupy jednej operacji o tej samej encji (hoście), których okna
  `[first_seen, last_seen]` nakładają się z zapasem 5 minut, są `related` (relacja liczona w kodzie,
  nie scalanie). Gdy `triage_next` ma ocenić grupę, której powiązana grupa dostała `true_positive`
  w ciągu `alerts.retriage_hours`, tekst misji dostaje o tym jedno zdanie (z powodem, do 300
  znaków). Werdykt nie jest kopiowany automatycznie.
