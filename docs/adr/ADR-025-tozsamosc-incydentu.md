# ADR-025: Jedna tożsamość incydentu między misjami i znane ślady emulacji

Status: przyjęty · Data: 2026-11-28 · Rozszerza: ADR-016 (oceny ustaleń), ADR-023 (ocena) ·
Weryfikacja: testy jednostkowe (`tests/unit/test_incidents.py`, `test_incidents_api.py`) i
przegląd na własnym serwerze w przeglądarce

## Kontekst

Zewnętrzna recenzja pilotażu: jedno zdarzenie (zrzut LSASS) dało osiem ustaleń w czterech
misjach huntu i dwóch misjach triage alertów, a SITREP podał „3 krytyczne, 11 wysokich". Plik
`ogar-<hex>.cmd` w %TEMP% i konto `T1136.001_CMD` to ślady własnej emulacji OGAR i Atomic Red
Team, ale system ich nie rozpoznał, bo kontekst emulacji bierze wyłącznie z tabeli akcji, a ta
na świeżej bazie jest pusta.

## Decyzja

### 1. Klucz incydentu liczy kod, w czasie odczytu

Nie scalamy ani nie usuwamy węzłów ustaleń: łańcuch dowodów każdej misji i audyt zostają.
`incident_key` (`ogar.knowledge.incidents`; nie w `graphs/kinds.py`, bo korzysta z klasyfikacji
encji z `knowledge.subjects`, która sama importuje `kinds`) składa się z:

1. rodzin technik (id przed kropką, posortowane); bez techniki ustalenie nie ma klucza i nie jest
   grupowane (jest wymienione osobno, nigdy pominięte);
2. hostów (encje-hosty; nazwa albo adres przez inwentarz zasobów i mapę adresów z obserwacji;
   zbiór posortowany, najwyżej 3; adres publiczny nie jest hostem; goła nazwa jest hostem, gdy
   inwentarz jest pusty albo ją zna);
3. artefaktu: najbardziej szczegółowy z: skrót pliku > nazwa pliku ze ścieżki > proces > konto /
   usługa / zadanie > domena lub adres zdalny (małe litery, może być pusty).

Czas nie wchodzi do skrótu (granica kubełka rozcinałaby zdarzenia niemal jednoczesne). To test
nakładania: zakresy `data.time_from`/`time_to` cytowanych obserwacji muszą się nakładać albo
leżeć w odstępie do 10 minut (łańcuchowo). Ustalenia bez danych czasowych tworzą osobną grupę
tego samego klucza, oznaczoną `time_unknown`.

Grupa (`incident_id` = skrót klucza i najwcześniejszego czasu) ma: ustalenia, misje, pierwsze i
ostatnie wystąpienie, najwyższą wagę, techniki, hosty, artefakt, ocenę analityka (jeśli którekolwiek
ustalenie ją ma; `confirmed` wygrywa) i kontekst emulacji. Zakres: środowisko (jak oceny); API
zwraca grupy istotne dla operacji, a członków z innych operacji wymienia z nazwy operacji.

Ocena jednego ustalenia incydentu jest tylko wyświetlana przy pozostałych („oceniono w tym
incydencie"); nie jest kopiowana pod inny `finding_match_key`, który pozostał bez zmian.

### 2. Raporty liczą incydenty

SITREP i raport końcowy: „3 incydenty, w tym 1 krytyczny; łącznie 11 ustaleń w 6 misjach",
każdy incydent raz, pod nim ustalenia. Raport misji dopisuje pod ustaleniem z incydentu widzianego
w innych misjach: „to samo zdarzenie: N ustaleń w M misjach, pierwsze <data>". Powód werdyktu
w kolejce alertów dostaje przyrostek „same incident as finding … in mission …", gdy incydent był
już oceniony albo znaleziony huntem (logika werdyktu bez zmian).

### 3. Znane ślady emulacji z samych danych (`ogar.emulation.traces`)

Czysty rozpoznawacz nad tytułem, opisem, encjami i tekstem/danymi obserwacji. Rodzaje:
`ogar_runner` (`ogar-<32 hex>.cmd`, nazwa z `emulation/service.py`), `atomic_convention`
(`T\d{4}(\.\d{3})?[_-]\w+`, ścieżki `AtomicRedTeam` / `atomic-red-team` / `\atomics\T\d{4}`,
`ExternalPayloads`, `Atomic task`, `Atomic Test`, `Invoke-AtomicTest`) i `atomic_bundle`
(rzadkie literały z lokalnego pakietu atomics: wartości domyślne argumentów i nazwy plików,
≥ 8 znaków, z `_`/cyfrą albo ≥ 3 etykietami domeny, nie nazwy systemowe, występujące w testach
dokładnie jednej techniki). Opakowanie `-EncodedCommand` celowo nie jest dopasowywane: zbyt ogólne.

To kontekst, nie werdykt: nic nie ukrywa, nie obniża wagi i nie trafia do agentów LLM. UI mówi
„wygląda na ślad emulacji", bo prawdziwa aktywność bywa nazwana tak samo.

## Konsekwencje

- Zero migracji i zero zapisów: wszystko liczone przy odczycie (5000 ustaleń grupuje się w ok.
  0,13 s; koszt zapytań to jedno ładowanie ustaleń i obserwacji środowiska).
- Dwa ustalenia o tym samym zdarzeniu, ale z różnym „najbardziej szczegółowym" artefaktem
  (np. jedno wymienia dwa pliki, drugie jeden) nie zostaną zgrupowane. To świadomy wybór:
  wolimy rozdzielić niż fałszywie scalić, a każdy członek zostaje widoczny.
