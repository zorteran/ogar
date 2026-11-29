# Changelog

Etapy 1–7 zrealizowano 2026-11-25/26 bez zatrzymywania się na akceptację (decyzja właściciela).
Model do prób: **Qwen 3.5 27B** na vLLM w sieci właściciela (bez „thinking"); pierwsze próby na
gemma4:26b (Ollama). Lab: Elastic 9.3.0, Zeek LTS, Suricata 8.0.8, Arkime 5.8.2, OpenSearch 2.19.1.
Testy: 277 jednostkowych/kontraktowych/architektury + 22 integracyjne; ruff i mypy --strict czyste.

Legenda weryfikacji: **LAB** = sprawdzone na labie z prawdziwym modelem i prawdziwymi usługami;
**TEST** = tylko testy automatyczne (mock LLM / atrapa API).

## Po recenzji platformy: kontekst emulacji tylko dla techniki ustalenia — 2026-11-29

- **Ustalenie nie dostaje już każdej emulacji hosta z okna misji.** Zostają uruchomienia tej
  samej techniki albo jej podtechniki (i odwrotnie). Ustalenie albo uruchomienie bez techniki
  nie jest tak zawężane. To kontekst, nie werdykt.

**TEST:** ustalenie T1059 na hoście z emulacją T1059 i T1071.001 dostaje tylko T1059; zwężenie
okna misji nadal odcina uruchomienie sprzed okna. Na labie niepowtarzane.

## Po recenzji platformy: nazwa przycisku to jego tekst — 2026-11-29

- **Etykieta dostępności nie zastępuje już tekstu na przycisku.** Pole wyboru i przełącznik
  biorą nazwę z widocznej etykiety (razem z wartością pola w środku). Karta hipotezy, intencji,
  ustalenia i węzeł grafu są nazywane swoją treścią. Przycisk strefy czasu w pasku mówi to,
  co pokazuje (np. `UTC`), a dłuższe wyjaśnienie zostaje w podpowiedzi.

**TEST:** źródła UI nie nadają tym przyciskom osobnej etykiety. Na labie niepowtarzane.

## Po recenzji platformy: test Atomic pobierający z internetu — 2026-11-29

- **Test, który pobiera skrypt lub plik, jest oznaczony.** Dotyczy polecenia, które OGAR
  uruchamia po zatwierdzeniu, oraz kroku instalacyjnego, którego OGAR nie uruchamia. Lista
  testów, terminal (`fetch`) i zgłoszenie w bramce mówią o tym wprost. Żądanie, które
  wyrzuca treść (`curl -o /dev/null`, wbudowany beacon), oznaczenia nie dostaje.

**TEST:** polecenie z `DownloadString` jest oznaczone; beacon i wbudowany zestaw nie;
test z krokiem `curl -o plik` ma znacznik w API, w podglądzie akcji i w `ogar emulation tests`.
Na labie niepowtarzane.

## Po recenzji platformy: chińskie znaki w hipotezie — 2026-11-29

- **Zdanie hipotezy z ideogramami CJK jest odrzucane.** Model dostaje polecenie napisania
  go w języku wyjścia. Polski (w tym ogonki) i angielski przechodzą. Dotyczy intake, czatu
  i każdej innej ścieżki przez `add_hypothesis`.

**TEST:** zdanie po chińsku nie powstaje; zdanie po polsku jest zapisane. Na labie
niepowtarzane.

## Po recenzji platformy: nazwa szybkiej operacji w strefie UI — 2026-11-29

- **Nazwa `hunt-YYYYMMDD-HHMM` idzie przez `fmt.stamp`.** To ta sama strefa co reszta
  zegarów: domyślnie UTC, po przełączeniu — czas lokalny przeglądarki. Wcześniej nazwa
  brała `getHours()`, więc przy UI w UTC była godzinę do przodu.

**TEST:** kreator woła `fmt.stamp`, nie `getHours` / `getFullYear`. Na labie nie tworzono
operacji.

## Po recenzji platformy: czat nie zleca misji bramki — 2026-11-29

- **Misja uzupełniająca z czatu tylko sprawdza dane.** `suggest_follow_up` odrzuca prośbę,
  która każe misji opublikować regułę, włączyć detekcję albo uruchomić emulację. To akcje
  bramki zatwierdzeń. Zdanie, które każe szukać śladu emulacji albo już opublikowanej
  reguły w logach, zostaje misją.

**TEST:** „Opublikuj regułę i uruchom emulację" nie trafia do akcji; odpowiednik po
angielsku i „włącz regułę" też; polowanie na ślad emulacji przechodzi. Na labie
niepowtarzane.

## Po recenzji platformy: zbiór endpointu nie jest brakującą sondą — 2026-11-29

- **Luka `sensor_visibility` od wołającego nie nazywa zbioru endpointu** (ADR-031). To samo,
  gdy hipoteza intencji ma wyłącznie źródła tej rodziny. Program nadal sam zapisuje ten
  rodzaj, gdy sonda sieciowa nie widzi ruchu.
- **Pierwsze `inconclusive` przy pełnej widoczności zbioru endpointu wraca do planera.**
  Powtórzenie przechodzi i nie zapisuje luki. Zamknięcie po budżecie nie jest odsyłane.

**TEST:** odmowa luki nazwanej `endpoint.events.process` i luki sondy na hipotezie
wyłącznie endpointowej; odesłanie pierwszego `inconclusive` i brak luki przy powtórzeniu;
luka sondy przy hipotezie sieciowej i mieszanej zostaje. Na labie niepowtarzane.

## Po recenzji platformy, pkt 10: co gubi streszczenie — 2026-11-29

Pomiar na atrapie, bez labu i bez modelu. 400 hostów (`h-000`…`h-399`), 13 400 zdarzeń:
pierwsze 20 hostów po 100 zdarzeń, pozostałe 380 po 30. Kolejność jak w indeksie.

- **Zapytanie (limit 1000).** Zostaje 1000 wierszy, dokładnie 10 pierwszych hostów. 390
  hostów nie wchodzi do streszczenia, więc model widzi „10 distinct”, nie 400, i nie widzi
  liczby 13 400. Z tych 10 nazw w tekście są trzy najczęstsze (`h-000`…`h-002`); reszta
  jest tylko w liczniku kardynalności. 15 wierszy próbki to sam `h-000`.
- **Analityka (limit 10 000).** Zostaje 10 000 wierszy: 287 hostów (ostatni ucięty, 20 z 30
  zdarzeń), 113 poza wynikiem. Tekst znowu podaje trzy nazwy i „287 distinct”.

Profil kolumny trzyma 5 najczęstszych wartości, tekst dla modelu pokazuje 3.

**TEST:** oba limity, zestaw nazw w tekście, kardynalność. Do labu tych hostów nie ładowano.

## Po recenzji platformy: treść logów jako dane — 2026-11-29

- **Linie poleceń i nazwy DNS** w tekście dla modelu są w znacznikach `[[data]]` …
  `[[/data]]`. Dotyczy streszczenia wyniku, linii DATA obserwacji, profilu zasobu, pivota
  i statystyki DNS. Znacznik w samej wartości jest rozbijany, więc nie zamyka bloku.
  Prompt workera mówi, że to treść logu, nie polecenie.

**TEST:** owinięcie `process.command_line` i `dns.question.name`, brak owinięcia
`host.name` i `user.name`, rozbicie `[[/data]]` w wartości, sekret nadal zamaskowany
wewnątrz bloku. Na labie niepowtarzane.

## Po recenzji platformy: sesje RDP, nie zdarzenia — 2026-11-29

- **`beacon_stats` paruje początek sesji z końcem.** Logowanie Windows (4624, 4625) z
  wylogowaniem (4634, 4647) oraz akcja „connect / attempt” z „disconnect / logoff” są jedną
  sesją. Liczba i odstęp, które widzi model, liczą sesje. Wiersz Zeeka bez takiej pary
  zostaje jednym połączeniem. 62 próby i 61 rozłączeń dają 62 sesje co ok. 68 s, nie 123
  zdarzenia co ok. 34 s.

**TEST:** para próba+rozłączenie, kody 4624/4634, wiersz bez roli bez zmian. Na labie
niepowtarzane.

## Po recenzji platformy: populacja zlecenia — 2026-11-29

Decyzja: [ADR-030](adr/ADR-030-populacja-zlecenia.md).

- **Lista hostów hipotezy** zostaje pusta, gdy wołający nic nie podał. Hosty, których nie ma
  w treści zlecenia, są usuwane. Podzbiór znanych hostów wymienionych w zleceniu jest
  uzupełniany do pełnej listy. Misja alertu nie jest rozszerzana.
- **Werdykt zapisuje, co przeszukano.** Do uzasadnienia dochodzi zdanie z udanych zapytań:
  brak filtra `host.name` albo lista hostów z `==` / `IN`. `refuted` pada, gdy te zapytania
  objęły tylko część populacji (hosty hipotezy, a bez nich inwentarz przy telemetrii
  endpoint) albo filtr jest nieczytelny (negacja, `LIKE`).

**TEST:** usunięcie hostów spoza zlecenia, dopisanie drugiego hosta wymienionego w zleceniu,
odmowa `refuted` przy `host.name == "ws-01"` gdy inwentarz ma też `ws-02`, zdanie
„Searched hosts” przy werdykcie bez filtra i z filtrem. Parser: projekcja nie jest filtrem,
`IN` i `TO_LOWER` są, `LIKE` jest nieczytelny. Na labie niepowtarzane.

## Po recenzji platformy: luka wymaga dowodu — 2026-11-29

Decyzja: [ADR-029](adr/ADR-029-luka-wymaga-dowodu.md).

- **Luka `data_source` nazywa zbiór.** Intake i `record_gap` zapisują ją tylko wtedy, gdy
  tekst podaje nazwę zbioru (`zeek.smb`), którego discovery nie ma albo który ma zero
  dokumentów. Zdanie o zdarzeniach, bez takiej nazwy, jest odrzucane za każdym razem.
  Operacja bez węzłów `data_source` to brak discovery, nie brak telemetrii. Powtórzenie
  tego samego zgłoszenia już nie przechodzi.
- **`host_coverage`** odpada, gdy nazwany host jest na liście raportujących w discovery.
- **`field`, `retention`, `other`** wymagają wiersza księgi zapytań tej misji, a przy luce
  z intencji — zapytania tej intencji.
- **`sensor_visibility`** liczona przez program przy werdykcie zostaje bez zmiany.

**TEST:** odmowa zdania bez nazwy zbioru (także drugie takie samo), odmowa przy braku
discovery, odmowa luki na zbiorze z dokumentami i na hoście, który raportuje, odmowa
`field` bez zapytania i `other` na intencji bez jej zapytania. Luka `zeek.smb` przy
discovery, które tego zbioru nie ma, zostaje. Na labie niepowtarzane: lokalnego modelu
nie ma, a wcześniejsze polowania Gemini (pkt 9) są właśnie tym przypadkiem, którego bramka
teraz nie wpuszcza.

## Po recenzji platformy, pkt 8: bramki jakości detekcji — 2026-11-29

Decyzja: [ADR-028](adr/ADR-028-bramki-jakosci-detekcji.md).

- **Cztery sprawdzenia w kodzie**, zapisane na walidacji kandydata. Prompt inżyniera detekcji
  bez zmian. Przykład zapytania budowany przez kod ma `METADATA _id, _index, _version`, bo
  bramka wymaga tego kształtu.
- **Nakładanie** czyta włączone reguły i grupy alertów silnika detekcji już zapisane w grafie
  operacji. Wspólna technika (także nadrzędna) i ten sam host trafiają do notatki. Brak
  zaimportowanych reguł jest sprawdzeniem „nie ma z czego liczyć".
- **Opis wobec zapytania:** plik, rozszerzenie, `dll,#liczba` i wartość w cudzysłowie nazwane
  w opisie muszą być w zapytaniu. Opis, który spójnikiem łączy dwie rodziny sygnału, wymaga
  warunku na każdą. Po jednej poprawce kandydat zostaje szkicem z błędem, nie znika.
- **Warianty obejścia** są wymaganym polem schematu (jedno do ośmiu) i sekcją przewodnika
  triage.
- **ES|QL bez agregacji** musi oddać `_id`, `_index` i `_version` (Elastic 9.3; na 9.4 silnik
  dopisuje `_id`, ale `KEEP` albo `DROP`, które je gubi, nadal otwiera duplikat). `STATS`
  dostaje notatkę, że deduplikacja po dokumencie go nie dotyczy. Atrapa SIEM w testach zna te
  trzy pola metadanych, gdy zapytanie o nie prosi.

**TEST:** bramki deduplikacji, literałów i rodzin sygnału, nakładania techniki nadrzędnej,
wymaganego pola obejścia, jednej poprawki i szkicu przy drugim tym samym błędzie. Na labie
kandydat `ef51b89e` nie był liczony ponownie: bramki działają przy tworzeniu kandydata, a
nowego kandydata nie składa się bez modelu.

Klient czatu oddaje z powrotem `extra_content` przy wywołaniu narzędzia. Bez tego drugi
krok pętli pada na końcówce, która tego bloku wymaga (podpis myśli Gemini). Pole jest
puste, gdy końcówka go nie przysłała.

## Po recenzji platformy, pkt 9: pomiar powtarzalności — 2026-11-29

Decyzja: [ADR-027](adr/ADR-027-pomiar-powtarzalnosci.md).

- **Rozrzut liczy program.** `ogar eval --repeat N` po tabeli przebiegów i agregacie drukuje drugą:
  sygnatura werdyktów (statusy hipotez posortowane, złączone `+`; brak hipotezy to `none`) i ile
  przebiegów ją dało, technika ustalenia z grafu i w ilu przebiegach wystąpiła, liczba ustaleń
  oraz tokeny jako minimum–maksimum. Rozrzut nie zmienia kodu wyjścia.
- **Ekran Jakość** ma kolumny Werdykty, Techniki i Ustalenia; przy tokenach widać zakres.
  Starszy plik wyniku nie ma technik: przeglądarka liczy werdykty i ustalenia ze zapisanych ocen,
  a techniki pokazuje jako brak.
- **Hunty bez playbooka.** Znacznik `no-playbook` dostają hunty, których technika nie ma playbooka
  (beaconing, tunel DNS, luka SMB, czyszczenie logów, WMI). W zestawie syntetycznym dosiany jest
  ślad T1047 (`whoami.exe` z rodzicem `WmiPrvSE.exe` na `ws-02`) i hunt `host-wmi-lateral`.
  Łańcuch GOAD znacznika nie dostaje, bo miesza WMI z technikami objętymi playbookiem. T1135
  nie doszedł: changelog nie podaje hosta, encji nie zgaduję.
- Test pomocy CLI składa białe znaki: przy 80 kolumnach Rich łamie `user create` na dwie linie
  i asercja padała na czystym drzewie.

**LAB (pilot GOAD):** zestaw `hard` × 5 na nowej operacji `eval-2026-11-29` (to samo okno
2026-11-22…2026-11-29 i te same indeksy co `recenzja-2026-11-28`, żeby nie dopisywać misji do
operacji recenzenta). 20 przebiegów, każdy ~9 s, 0 zapytań, 0 tokenów, sygnatura `none` 5/5,
ustalenia 0–0. Powód każdego: `LLM call failed: All connection attempts failed`. Po przebiegu
TCP do endpointu modelu (port 8000) zwraca odmowę połączenia. To nie jest pomiar powtarzalności
modelu. Dwadzieścia misji zostało w stanie `open`. Ekran Jakość pokazuje ten przebieg (werdykty
„brak 5/5”, techniki „brak”, ustalenia 0–0, tokeny 0–0) oraz, na pliku z 2026-11-27, rozrzut
wyliczony ze starych ocen (techniki: brak).
Tego samego dnia, po odmowie lokalnego endpointu, jeden przebieg `goad-password-spray` poszedł
na darmowy tier Gemini (klucz z `.env`, adres tylko w zmiennej procesu, nic w repozytorium).
`gemini-3.5-flash-lite` (24 s, 7523 tokeny), `gemma-4-31b-it` (243 s, 5375 tokenów, planner
dostał 503 „high demand”) i `gemini-3.5-flash` (251 s, 6554 tokeny). Każdy zamknął hipotezę
jako `inconclusive` z luką „brak telemetrii” i wysłał zero zapytań do SIEM. Zestawu `hard` × 5
na tym tierze nie było: dwadzieścia takich przebiegów nie mierzy powtarzalności. Na operacji
została jedna misja `open` z pierwszego błędu 400 (brak podpisu myśli, zanim klient zaczął go
oddawać) i trzy misje zamknięte bez zapytań.
**TEST:** agregacja sygnatur, technik i zakresu ustaleń; stary punkt odniesienia bez nowych pól
nadal się wczytuje; znacznik `no-playbook`; ślad T1047 w seedzie.

## Po recenzji platformy, pkt 7: odsiew alertów i incydenty alertów — 2026-11-28

Decyzja: [ADR-026](adr/ADR-026-odsiew-alertow.md). Rozszerza ADR-022.

- **Odsiew bez modelu.** Przy każdej synchronizacji grupa dostaje dyspozycję wyliczoną przez
  program, z powodem: `emulation` (zatwierdzona emulacja OGAR-a na hoście w oknie alertu),
  `known_incident` (zdarzenie ma już werdykt albo ocenę), `expected` (aktywny fakt na hoście
  obejmuje wszystkie techniki reguły z SIEM-a), `recurring` (co najmniej 20 alertów w co
  najmniej 12 różnych godzinach), `to_triage` (reszta, uporządkowana punktacją: waga, taktyka,
  nowość). To nie werdykt: nic nie jest ukrywane ani zamykane, odsianą grupę można ocenić ręcznie.
- **Incydent alertów.** Grupy jednego hosta, które zaczęły się w odstępie do 10 minut (łańcuch
  do 60 minut i 12 grup), to jeden incydent i jedna misja modelu; werdykt i wpis audytu dostaje
  każdy członek. Budżet liczy incydenty. Grupa „tła" nigdy nie skleja incydentu.
- **Etykiety.** Werdykt jest pokazywany jako „zdarzenie potwierdzone / niepotwierdzone /
  wyjaśnione / nierozstrzygnięte", a obok druga oś (ocena analityka albo złośliwe / wyjaśnione /
  nieocenione). Wartości zapisane w bazie bez zmian.
- UI: widok incydentów z rozwijanymi wierszami, zakładki Do oceny / Odsiane / Ocenione,
  powód przy odsianej grupie, przycisk „oceń mimo to". CLI: `alerts list --disposition`,
  `alerts triage-incident`. Nowe ustawienia w sekcji `alerts`.

**LAB (pilot GOAD, Qwen 27B), te same 102 grupy co w recenzji:** 22 incydenty; dyspozycje grup:
94 do oceny (w tym 77 reguł z logów, których kolejka sama nie bierze), 6 znany incydent, 2 tło.
Jeden przebieg kolejki: 3 misje, 14 grup z werdyktem (11 potwierdzonych, 3 niepotwierdzone),
6 minut, ok. 1,17 mln tokenów wejściowych; po nim kolejka reguł detekcji jest pusta. Recenzent
w 21 minut ocenił 3 grupy. Trafności tych 14 werdyktów nie sprawdzałem ręcznie.
**Nie wystąpiły na pilocie:** dyspozycje `emulation` (pusta baza akcji) i `expected` (brak
faktu z technikami) — tylko testy. Zapytanie o godziny przeszło też test na Elasticsearch 9.3.

## Po recenzji platformy, tura 2: dane obserwacji, techniki, incydenty — 2026-11-28

Punkty 3–5 z `docs/TODO.md`. ADR-024 (technika ustalenia z zamkniętej listy), ADR-025
(tożsamość incydentu).

- **Dane obserwacji wypełnia program (pkt 3).** Każda obserwacja ma `data` i linię `DATA:`
  wyliczone z wyniku zapytania: liczba wierszy, zakres czasu, najczęstsze wartości, agregaty,
  adres z nazwą hosta. Liczby i czasy w tekście modelu, których nie ma w wyniku, zleceniu ani
  zapytaniu, są raz odsyłane do poprawy; powtórzone zostają z oznaczeniem
  `unsupported_numbers` (obserwacja, ustalenie, wynik intencji, uzasadnienie werdyktu,
  podsumowanie misji). Zdanie o związku przyczynowym albo udanej kompromitacji musi wskazać
  obserwację łączącą (`link_observation`), inaczej dostaje `unlinked_causal_claim`. Raport i UI
  pokazują linię danych i oba oznaczenia.
- **Technika ustalenia z zamkniętej listy (pkt 4).** Dozwolone są techniki hipotezy (z rodziną
  w lokalnym STIX), playbooków intencji i reguły alertu; lista jest enumem w schemacie
  narzędzia. Inna technika to trop (`record_lead` z `technique_id`), nie etykieta. Pokrycie
  rozróżnia „potwierdzone przez analityka", „potwierdzone, czeka na ocenę" i „odrzucone
  oceną"; licznik „potwierdzone" liczy tylko pierwsze.
- **Incydent zamiast ośmiu ustaleń (pkt 5).** Tożsamość incydentu liczy program przy odczycie:
  rodziny technik + hosty + artefakt, z testem nakładania się czasu; ustalenia o tym samym
  pliku lub hashu na wspólnym hoście i w tej samej rodzinie technik łączą się mimo różnych
  list hostów. Niczego nie scalamy w bazie. Nowy endpoint `/incidents`, liczniki incydentów
  w podsumowaniu, SITREP i raport końcowy liczą incydenty, lista ustaleń grupuje po incydencie.
  Ślady emulacji rozpoznawane z samych danych (plik `ogar-<hex>.cmd`, konwencje Atomic Red
  Team) jako kontekst na ustaleniu i incydencie.
- **Werdykt a tropy.** `refuted` jest odrzucane, gdy misja ma trop z tą samą techniką (worker
  znalazł ją poza hostami hipotezy).

**LAB (pilot, Qwen 27B):**
- Misja o WMI po pkt 3: linie danych zgodne z wynikami („2× whoami.exe" tam, gdzie recenzent
  dostał „6 razy"), 4 teksty odesłane do poprawy i poprawione, 1 liczba oznaczona jako
  niepotwierdzona, 5 obserwacji łączących w podsumowaniu, czas misji bez zmian (ok. 2 min).
- Dane recenzenta po pkt 5: zrzut LSASS to 1 incydent z 6 ustaleń w 6 misjach (było 15 grup,
  jest 11). Pierwsza wersja zostawiała go w kilku grupach i oznaczała `System32` jako ślad
  emulacji; poprawione (indeks literałów z paczki Atomic wyłączony).
- Misja po pkt 4: ustalenie dostało technikę z listy, zrzut LSASS na innym hoście trafił do
  tropu z techniką. **Ta sama misja pokazała, czego to nie naprawia:** hipoteza o LSASS wyszła
  „odrzucona", bo intake zawęził ją do kontrolerów domeny (stąd reguła o tropach powyżej,
  sprawdzona tylko testem), a aktywność bota labu dostała etykietę T1047, choć to nie WMI.
  Zamknięta lista pilnuje spójności etykiet z hipotezą, nie trafności ustalenia.
**TEST:** kolory i liczniki pokrycia w UI, grupowanie na liście ustaleń, SITREP z incydentami.

## Po recenzji platformy, tura 1: ciche zera, blokady, model wieloosobowy — 2026-11-28

Recenzja: `docs/reviews/2026-11-28-recenzja-platformy.md`; kolejność prac w `docs/TODO.md`.

- **Ciche zera w ES|QL (pkt 1).** Porównanie `==` na polu wielowartościowym (np.
  `event.action: ["end","start"]` z Elastic Defend) gubi wiersz, a wynik miał status „ok".
  Ostrzeżenia Elasticsearch (nagłówki `Warning`) są teraz częścią wyniku: trafiają do ledgera
  (migracja `0015`), do tekstu dla modelu („wynik NIEPEŁNY") i do UI. Guard odrzuca takie
  porównania z podpowiedzią (`MV_CONTAINS` / `MATCH` / `find_events`) dla listy znanych pól
  i dla pól, których nauczył się z ostrzeżeń. Obserwacja „odrzuca" oparta na wyniku
  z pominiętymi wierszami jest odrzucana.
- **Blokady doradcze (pkt 2).** Blokada misji i kolejki była zwalniana na innym połączeniu niż
  to, które ją wzięło, i zostawała w puli. Teraz siedzi na własnym połączeniu bez puli,
  zamykanym po zakończeniu, także przy błędzie i anulowaniu. Zajęta kolejka alertów zwraca
  `queue_busy` z informacją, kto ją trzyma, a UI to pokazuje.
- **Model wieloosobowy (pkt 6, część w kodzie).** Zatwierdzić akcję musi ktoś inny niż
  zgłaszający (`api.require_second_approver`, domyślnie włączone; przy `api.auth: none`
  nieegzekwowalne — serwer ostrzega, UI pokazuje stały znacznik). Limit równoległych misji
  (`engine.max_concurrent_missions`, domyślnie 2) z kolejką FIFO i stanem „w kolejce".
  `docs/DEPLOYMENT.md`: sekcja „Przed pilotem w SOC-u".

**LAB (pilot):** zapytanie z recenzji (`event.action == "start"`) jest odrzucane z podpowiedzią,
wersja z `MV_CONTAINS` wykonuje się; po restarcie w `pg_locks` nie ma blokad doradczych.
**TEST:** test integracyjny blokad na prawdziwym Postgresie z pulą 2 połączeń nie przechodził
na starym kodzie (3 z 5 przypadków); test integracyjny ostrzeżeń na Elasticsearch 9.3.
Zatwierdzanie przez drugą osobę i kolejka misji: tylko testy, UI nieoglądane.
**Zostaje z pkt 6:** przełączenie pilota na logowanie (konto zakłada właściciel), role per operacja.

## Archiwum i usuwanie operacji, lista operacji jako tabela — 2026-11-28

Pytanie właściciela: „co jeśli chcę usunąć albo zarchiwizować operację? i jest dużo kwadratów”.
Opis UI: `docs/UX.md` §5h.

- **Archiwum (migracja 0014):** `operation.archived_at / archived_by / archive_reason`.
  `POST /api/operations/{id}/archive` (powód 3–500 znaków) i `/unarchive` (lead), CLI
  `ogar operation archive|unarchive`, `operation list --archived|--all`. Odmowa `operation_busy`
  (409, z `blockers`), gdy jest misja `running`, zadanie w toku albo wniosek `pending`.
  Zarchiwizowana operacja jest **tylko do odczytu w warstwie usług** (`Operation.require_writable`,
  kod `operation_archived`, 409): nowe misje i uruchomienie istniejącej, zapytania do SIEM/Arkime
  (ledger), zadania, alerty (sync/triage), zakres, inwentarz, teren, fokus, fazy, wnioski i
  decyzje o akcjach, praca nad detekcją, oceny ustaleń, notatki/tropy misji, harmonogramy
  (`due_schedules` je pomija). Odczyt, raporty i eksporty działają.
- **Usuwanie (tylko pusta operacja):** `DELETE /api/operations/{id}?confirm=<nazwa>` (admin);
  409 `operation_not_empty` z liczbami, gdy są misje, wpisy ledgera, wnioski, kandydaci detekcji,
  alerty z werdyktem, oceny ustaleń, wpisy pamięci albo harmonogramy. Usuwa wiersz i dane
  środowiska tej operacji (graf); wpisy audytu zostają (`audit_log.operation_id` nigdy nie był
  kluczem obcym, więc bez zmiany schematu). CLI `ogar operation delete <nazwa> --confirm <nazwa>`.
- **UI:** tabela z sortowaniem, filtrami Aktywne/Zarchiwizowane/Wszystkie i środowiska,
  przełącznik Tabela/Karty, menu wiersza (też na pulpicie), pasek „zarchiwizowana, tylko do
  odczytu”, wyłączone przyciski zapisu. `GET /api/operations?archived=false|true|all` (domyślnie
  aktywne), `GET /api/operations/overview` (liczby w jednym wywołaniu).

**TEST** (testy jednostkowe + przeglądarka na serwerze z danymi testowymi); nie sprawdzano na labie.
## Pętla detekcji zamknięta na pilocie; dwie poprawki z zatwierdzania — 2026-11-28

- **Instancja a środowisko.** Dwie instancje OGAR-a z różną konfiguracją dzieliły jedną bazę;
  zatwierdzenie akcji na tej, która nie obsługuje środowiska operacji, wykonało ją z jej listami
  dozwolonych i oznaczyło jako nieudaną. Teraz taka instancja odmawia zgłoszeń i zatwierdzeń
  (`environment_not_configured`), a akcja zostaje w kolejce.
- **Weryfikacja emulacji dla reguł progowych.** Endpoint weryfikacji zwracał błąd 500 dla reguły
  `threshold` w KQL. Reguła jest teraz odtwarzana w ES|QL z własnym progiem i licznością;
  reguła, której nie da się odtworzyć, albo odrzucone zapytanie dają wynik „nie wykonano",
  nie „pominięto".

**LAB (pilot GOAD):** ustalenie o sprayu → reguła progowa (indeks `logs-*`, jedna taktyka na
technikę) → commit do repozytorium reguł i wyłączona reguła w przestrzeni Kibany `ogar`
(zatwierdzone przez właściciela w bramce) → emulacja sprayu po LDAP na `winterfell`
(15 nieudanych logowań na 15 kont) → weryfikacja: **detected**, 1 trafienie.
Odmowa instancji nieobsługującej środowiska: tylko test.

## Przewodnik w UI: „co dalej", pomoc ekranów, samouczek — 2026-11-28

Uwaga właściciela: „nie wiadomo za bardzo, co tam klikać". Opis: `docs/UX.md` §5g.

- **„Co dalej" na pulpicie operacji:** dziesięć kroków w kolejności pracy (operacja → discovery →
  inwentarz → alerty → misja → ocena ustaleń → detekcja → zatwierdzenie → emulacja → raport).
  Stan kroku wynika z danych, jeden krok jest wyróżniony jako następny i ma przycisk prowadzący
  w to miejsce. Panel zwija się do jednej linii (pamiętane per operacja). Lista operacji bez
  operacji tłumaczy, czym jest operacja.
- **Pomoc ekranu:** przycisk „?" (także klawisz `?` i paleta poleceń) otwiera panel: do czego
  służy ekran, typowe kliknięcia, pojęcia; skróty klawiszowe jako druga sekcja.
- **Samouczek:** osiem dymków po menu i górnym pasku przy pierwszym wejściu; bez zasłaniania
  ekranu, do pominięcia (Esc) i ponownego uruchomienia z pomocy.

**LAB (pilot):** pulpit operacji z prawdziwymi danymi wskazał „Oceń ustalenia (czeka: 14)" jako
następny krok; pierwszy dymek samouczka i panel pomocy ekranu Akcje obejrzane w przeglądarce.
Pozostałe ekrany i cały samouczek sprawdzane na serwerze z danymi testowymi. Nie da się
wyprowadzić z danych: czy raport przeczytano, czy regułę opublikowano, czy emulację zweryfikowano.

## Po przebiegu end-to-end: bramka, okno misji, redakcja, alerty, UI — 2026-11-28

Druga i trzecia grupa uwag z przebiegu opisanego niżej.

**Bramka i detekcje**
- Akcja w kolejce ma `preview` liczone przez serwer z zapisanych artefaktów: treść reguły
  (zapytanie, indeksy, próg, techniki, „wyłączona"), pliki commita z TOML-em, polecenie emulacji
  z informacją o sprzątaniu. Szuflada akcji i nowa szuflada detekcji pokazują to w UI;
  `ogar detection show` w terminalu.
- `GET …/detections/publish-options`: okno publikacji z góry mówi, których akcji brakuje w
  zakresie, a przestrzeń Kibany to lista z allowlisty. Błędy API mają pole `code`.
- Technika w regule jest przypisana do jednej taktyki (najwcześniejszej), nie do wszystkich.
- Testy Atomic z wymaganiami wstępnymi: OGAR ich nie uruchamia (air-gap), ale zgłoszenie mówi
  o tym wprost (`HAS PREREQUISITES NOT RUN BY OGAR`), a `ogar emulation tests` je oznacza.
- Z UI: etap kandydata, zgłoszenie emulacji, weryfikacja wykonanej emulacji.

**Misje**
- Okno czasu misji (`last_hours` albo od–do) egzekwowane przez program w `QueryService.run`
  i w guardzie sieciowym; okno poza zakresem operacji jest odrzucane, nie przycinane.
- Redakcja sekretów w kodzie (`evidence/redact.py`): w tekście dla modelu i przy zapisie
  obserwacji, ustaleń, luk, tropów i podsumowań. Evidence store zostaje surowy.
- Ustalenie dostaje `emulation_context`: zatwierdzone emulacje OGAR-a na tym samym hoście
  w oknie misji. To kontekst, nie werdykt; nie trafia do modelu.
- Raport: część deterministyczna renderowana przy odczycie (ocena jest aktualna), bez
  „[N step(s) left]", etykiety w języku raportu, hipoteza w całości tylko raz.
- Misje przerwane restartem serwera są oznaczane jako przerwane (sprawdzenie po dzierżawie);
  `ogar mission recover`.
- Czat zamkniętej misji proponuje misję uzupełniającą zamiast wskazówki dla plannera.
- Propozycje faktów o adresach loopback / link-local są odrzucane.

**Alerty, środowisko, wywiad**
- Lista alertów: najpierw nowe i błędne, potem waga, potem czas. Werdykt grupy przechodzi między
  operacjami tego samego środowiska, jeśli od oceny nie było nowych alertów. Grupy na tym samym
  hoście, które zaczęły się albo ostatnio zadziałały w odstępie 5 minut, są oznaczone jako
  powiązane; triage dostaje werdykt powiązanej grupy jako fakt.
- Inwentarz hostów: operacja bez własnego dziedziczy najnowszy z innej operacji środowiska.
- Trafienia IOC są liczone per środowisko.
- Sonda źródła proponuje indeksy alertów; ostrzeżenia mają kody.
- Z UI: discovery, synchronizacja i import inwentarza, edytor fokusu zagrożeń.

**UI:** czas w UTC z przełącznikiem na lokalny, okna zamykane przez Escape i zmianę ekranu,
kliknięcie tła nie kasuje wypełnionego formularza, etykiety pól wyboru, opisy akcji w kreatorze,
ocena ustalenia bez domyślnego wyboru.

**LAB (pilot GOAD):** misja z oknem 14 h — wszystkie 17 zapytań w oknie, hasło z linii poleceń
nie pojawia się w wynikach ani raporcie, ustalenie o zadaniu zaplanowanym ma w kontekście
emulację T1053.005 z tej samej minuty; podgląd reguły w oczekującej akcji; sonda znalazła indeks
alertów; ekrany Akcje, Detekcje, Alerty i nowa misja obejrzane w przeglądarce. Znaleziony i
poprawiony błąd: `last_hours` było odrzucane przy ruchomym oknie operacji.
**TEST / niesprawdzone na żywo:** odzyskiwanie misji po restarcie, dziedziczenie werdyktu
alertu i inwentarza, przycisk weryfikacji emulacji, zapis etapu i fokusu z UI, czat
z misją uzupełniającą. Publikacja i emulacja nadal czekają w bramce na człowieka.
**Znane:** relacja „powiązane" po emulacji łączy kilkanaście grup na host; kontekst emulacji
wymienia wszystkie emulacje hosta w oknie, bez zawężenia do techniki.

## Przebieg end-to-end oczami analityka i poprawki poprawności wyników — 2026-11-28

Pełny tor na pilocie GOAD w nowej operacji (kreator w UI → discovery → hunt łańcucha
spray / zdalne wykonanie / kerberoasting → ocena ustalenia → reguła → bramka → triage alertów),
każde twierdzenie misji sprawdzane własnym zapytaniem w Elasticu. Liczby w dowodach się zgadzały;
błędne bywały wnioski, pokrycie i luki. Poprawione:

- **Pokrycie ATT&CK** liczyło każdą technikę hipotezy wg statusu hipotezy, więc kerberoasting
  wyszedł „potwierdzony", choć misja go nie potwierdziła. Teraz hipoteza wielotechnikowa zalicza
  technikę tylko wtedy, gdy niesie ją ustalenie tej hipotezy (także podtechnika / technika
  nadrzędna); reszta dostaje `inconclusive`.
- **Intake: jedna rodzina technik na hipotezę** (reguła w kodzie, limit hipotez 3 → 4). Łańcuch to
  kilka hipotez, po jednej na krok — dzięki temu każdy krok ma własną intencję i własny playbook.
  Triage alertu jest wyjątkiem (jedna hipoteza z technikami reguły).
- **Werdykt nie może przeczyć ustaleniom:** `refuted` jest odrzucane, gdy hipotezę wspiera
  ustalenie; `inconclusive` planner dostaje raz do ponownego rozważenia, gdy ustalenie niesie
  technikę hipotezy.
- **Indeksy alertów poza zapytaniami o zdarzenia.** Alerty Kibany to kopie zdarzeń (z tym samym
  `event.dataset`), więc zapytania po całym zakresie liczyły zdarzenia podwójnie (zmierzone:
  3 zdarzenia + 4 kopie). `QueryService.targets_for` zwraca domyślnie tylko wzorce zdarzeń;
  kolejka alertów i przegląd detekcji proszą o indeks alertów jawnie. Dotyczy też discovery,
  baseline'u, sweepu IOC, backtestu i listy `index` w generowanych regułach. Guard nadal
  pozwala nazwać indeks alertów wprost.
- **Mapa adres–host–rola dla agentów.** Discovery zbiera adresy hostów z `host.ip`, synchronizacja
  katalogu oznacza kontrolery domeny (migracja `0013_asset_roles`). Wynik narzędzia dostaje linię
  `ADDRESS MAP` dla adresów obecnych w tekście, a intake i planner krótką tabelę hostów.
- **Klient LLM:** całkowity limit czasu wywołania (`llm.timeout_s`, domyślnie 300 s, jedno
  ponowienie). Misja triage'u wisiała 30+ minut na wywołaniu, na które serwer modelu nie
  odpowiadał i którego nie przerywał limit odczytu httpx. `kill -USR1` na `ogar serve` zapisuje
  w logu, gdzie czeka każde zadanie asyncio.
- **Prompty i playbook:** bez wniosków przyczynowych ponad obserwacje, luka tylko dla tego, czego
  szukano, zapytania playbooka przed „nie występuje", bez haseł w tekście; kerberoasting — jeden
  bilet RC4 dla konta użytkownika wystarcza, semantyka pól 4769.

**LAB (pilot GOAD, Qwen 27B), ten sam brief przed i po:** przed — 2 hipotezy po 3 techniki,
kerberoasting pominięty mimo biletu w obserwacji, adres hosta castelblack trzykrotnie opisany jako
winterfell, fałszywa luka „kontrolery to stacje", wniosek o kompromitacji konta bez dowodu.
Po — 3 hipotezy, wszystkie `supported`, poprawne hosty, T1047 przy WMI, 0 zapytań po indeksie
alertów, 2,5 min i 433 tys. tokenów. To jeden przebieg: przebieg pośredni (przed regułą o
werdykcie) znalazł kerberoasting, ale odrzucił zdalne wykonanie, więc zmienność modelu zostaje.
**Niesprawdzone:** publikacja reguły i emulacja (akcje czekają w bramce na człowieka), zrzut
zadań na sygnał, limit czasu na prawdziwym zawieszeniu (tylko test), migracja 0013 poza pilotem.
**Zostało z listy:** podgląd reguły w bramce, redakcja haseł w kodzie (dziś tylko prompt), okno
czasu misji w UI, powiązanie ustaleń z własną emulacją, odświeżanie oceny w raporcie, odzyskiwanie
misji po restarcie serwera, liczenie tego samego zdarzenia z dwóch zbiorów (`system.security`
i `endpoint.events.security`), uwagi UX.

## Werdykt na dwóch osiach: sprawdzenie na pilocie i zawężenia — 2026-11-27

Decyzja: [ADR-023](adr/ADR-023-werdykt-na-dwoch-osiach.md). Uzupełnia wpis poniżej (backend).

- Propozycje faktów z powtarzalności zawężone po próbie na danych pilota (pierwsza wersja
  proponowała m.in. wyjaśnienie zrzutu LSASS na `castelblack` i fakty o `powershell.exe`):
  podmiotem może być tylko host albo adres znany inwentarzowi, a każda technika musi mieć
  wyłącznie taktyki `discovery` / `lateral-movement` / `execution`. Reszty program nie proponuje;
  człowiek nadal może taki fakt wpisać sam.
- Ustalenie zapisane bez encji jest dopasowywane do faktów po hostach swojej hipotezy.
- UI: druga plakietka (złośliwa / wyjaśniona / nieoceniona) przy werdykcie hipotezy, znacznik
  „wyjaśnione faktem" na ustaleniu, czwarty wynik „wyjaśniony" na ekranie alertów, kolumna
  „wyjaśnia" i pole technik w formularzu faktu, ostrzeżenie przy akceptacji propozycji.
- **LAB (pilot GOAD, Qwen 27B):** fakt na hoście `winterfell` (bot labu: `qwinsta`, RDP) z listą
  technik, potem trzy ponowne oceny grupy „Windows Account or Group Discovery". Fakt był za
  każdym razem przypięty do ustaleń jako kontekst, ale **grupa ani razu nie dostała wyniku
  „wyjaśniony"**: model w każdym przebiegu przypisał ustaleniom inny zestaw technik i zawsze
  któraś wychodziła poza listę faktu (kolejno: T1016/T1021.001/T1072, potem T1059.001/T1053.005).
  Reguła zadziałała tak, jak ją zapisano (lepiej nie wyjaśnić niż wyjaśnić błędnie), ale przy
  tym modelu druga oś w praktyce zależy od oceny analityka.
  Skan powtarzalności na danych pilota po zawężeniu: 0 propozycji.
  **TEST:** ścieżka „wyjaśniona" od faktu do wyniku kolejki — tylko testy jednostkowe.
  W przeglądarce na pilocie obejrzane: ekran wiedzy z kolumną „wyjaśnia" i filtr „wyjaśniony"
  na ekranie alertów; plakietki oceny na misji podwykonawca obejrzał na danych testowych.
- **Znane:** 13 odrzuconych propozycji w środowisku `goad` to mój przebieg próbny; fakt przyjęty
  po zapisaniu ustalenia nie wyjaśnia go wstecz; powtórzenie tego samego huntu na tym samym
  oknie liczy się do powtarzalności jak nowe wystąpienie.

## Werdykt na dwóch osiach, fakty wyjaśniające (ADR-023) — 2026-11-27

- Fakt ma opcjonalne `explains_techniques` (migracja 0012; id sprawdzane z lokalnym STIX, wielkie
  litery, posortowane, bez duplikatów, maks. 20): API `POST/GET .../facts`, `ogar asset fact add
  --explains T1021.006` (powtarzalne), szkic faktu z oceny ustalenia.
- `technique_covered` / `explaining_facts` w `graphs/kinds.py`: `T1021` obejmuje `T1021.006`,
  nigdy odwrotnie; ustalenie jest wyjaśnione, gdy fakt obejmuje KAŻDĄ jego technikę; ustalenie bez
  technik nigdy. Ustalenie dostaje `explained_by` (obok `context_facts`), łączone przy deduplikacji.
- Ocena hipotezy (`malicious` / `explained` / `unassessed`, tylko dla `supported`) liczona przy
  odczycie z aktywnych faktów i ostatnich ocen analityka (`knowledge/assessment.py`): w
  `GET /api/missions/{id}` i `hunt-nodes` (pola `assessment`, `explained_by`), w `summary`
  (`assessments`) i w raporcie obok werdyktu. Odwołany fakt przestaje wyjaśniać od razu.
- Kolejka alertów: czwarty werdykt `explained`; filtr `verdict=explained`,
  `GET .../alerts/counts`; `QueueRun.proposed_facts`.
- `knowledge/recurrence.py`, `ogar knowledge propose-recurring -o <operacja>` i wywołanie po
  przebiegu kolejki: para (encja, zestaw technik) w >= 3 potwierdzonych ustaleniach z >= 2 dni
  (bez oceny `confirmed`) daje propozycję faktu (`system:recurrence`); bez modelu.
- **TEST:** `tests/unit/test_explaining_facts.py`; nie sprawdzone na labie z prawdziwym modelem.

## Trudniejsze ataki i łańcuch na klonie GOAD — 2026-11-27

- `ogar emulation scenario --keep-artifacts`: krok łańcucha bez sprzątania (np. zaplanowane
  zadanie, które ma się wykonać później). Wniosek mówi wprost „NO CLEANUP", pominięte polecenie
  sprzątające jest zapisane w parametrach akcji.
- Intake nie przyjmuje już za pierwszym razem deklaracji „tej telemetrii nie ma", jeśli w
  środowisku są dane: nazwa datasetu nie mówi, jakie zdarzenia zawiera. Pierwsza taka
  deklaracja wraca z listą datasetów; powtórzona jest przyjmowana, więc prawdziwa luka dalej
  jest wynikiem. Powód: w pomiarze model dwa razy uznał z góry, że nie ma zdarzeń 4769, choć
  były w `system.security`.
- `evals/golden_goad.yaml`: cztery nowe polowania (`hard`): password spraying, Kerberoasting,
  ruch boczny przez WMI, łańcuch.
- **LAB (przez bramkę, wszystko na klonach):** password spraying na `winterfell` (15 kont,
  4625/4776), udział administracyjny i zdalny proces przez WMI z `winterfell` na
  `castelblack`, zaplanowane zadanie z zapisanymi poświadczeniami na `castelblack`, z którego
  `klist get` zażądał biletu usługi dla `jon.snow` (4769, RC4).
- **Pomiar (Qwen 27B, po jednym przebiegu na konfigurację, dwie rundy):** po poprawce intake
  pojedyncze techniki 3/3 z playbookami i 3/3 bez. Łańcuch 0/4: werdykty cząstkowe są
  `supported`, ale żaden przebieg nie zebrał wszystkich ogniw naraz (brakuje `klist` albo
  `jon.snow`). Playbooki: bez różnicy w trafności; zużycie tokenów w drugiej rundzie 1,25 mln
  z playbookami wobec 1,31 mln bez. Zostają włączone; próba jest za mała na mocniejszy wniosek.
- **Znane / nie zrobione:**
  - AS-REP roasting nie wykonany: żaden test Atomic nie działa bez narzędzi z internetu.
  - Sesja SSH z kluczem nie ma biletu TGT ani poświadczeń sieciowych, więc testy, które ich
    wymagają, nie działają wprost; działają testy z jawnym kontem i hasłem (w formie UPN,
    filtr argumentów odrzuca ukośnik wsteczny) albo zadanie z zapisanymi poświadczeniami.
  - Na `castelblack` zostało zadanie „Atomic task" (codziennie 21:05, `klist get`).
  - SSH na dwóch klonach z Server 2016 nadal nie zainstalowany.
  - Po zrzucie LSASS `castelblack` przestał uwierzytelniać i przez ok. godzinę wysyłał kilka
    zdarzeń na kwadrans; OGAR tego nie zauważył. Nie ma wykrywania hosta, który zamilkł.

## Kolejka alertów z automatycznym triage'em — 2026-11-27

Decyzja: [ADR-022](adr/ADR-022-kolejka-alertow.md).

- `hunt/alert_queue.py`: grupy alertów (sygnatura + host), stany `new → triaging → triaged |
  failed`, synchronizacja jednym zapytaniem grupującym na pole sygnatury, triage grupy jako
  misja ograniczona do jej hosta, werdykt grupy liczony przez kod z werdyktów hipotez, kolejka
  z budżetem na przebieg i na dobę, karencja ponownej oceny, blokada na operację. Grupy z nazw
  reguł w zwykłych logach (`log_rule`, np. tagi konfiguracji Sysmona) są listowane, ale kolejka
  sama ich nie ocenia (`alerts.auto_kinds`). OGAR niczego nie zmienia w SIEM-ie.
- CLI `ogar alerts sync | list | triage | triage-one | run-due` (cron); API
  `GET …/alerts`, zadania `alert_sync` i `alert_triage`; ekran „Alerty" w UI.
- **LAB (klon GOAD, prawdziwe alerty Kibany):** synchronizacja dała 92 grupy (14 z reguł
  silnika detekcji, 78 z tagów Sysmona). Przebieg kolejki z limitem 3: ocenione w kolejności
  ważności „LSASS Memory Dump Creation" i „Potential Credential Access via Windows Utilities"
  na `castelblack` oraz „Windows Account or Group Discovery" na `winterfell` — wszystkie
  `true_positive`, z kontem, linią poleceń i odwołaniami do obserwacji; pozostałe grupy
  pominięte z powodem (budżet przebiegu, rodzaj), licznik dobowy 3/20. Trzecia grupa to nie mój
  scenariusz, tylko powtarzalne `qwinsta` uruchamiane przez skrypt wbudowany w GOAD.
  **TEST:** karencja i ponowne otwarcie grupy, budżet dobowy, blokada przy dwóch przebiegach
  naraz (na Postgresie tylko w testach jednostkowych z atrapą), `run-due` z crona.
- **Znane:** kolejka czyta tylko źródło główne operacji; przy ponad 10 tys. wierszy grupowania
  liczniki są częściowe i nie ma o tym znacznika.

## Pętla detekcji na prawdziwej Kibanie — 2026-11-27

- **Przegląd alertów zna silnik detekcji Kibany** (`hunt/alerts.py`): sygnatury z
  `kibana.alert.rule.name` są listowane obok alertów sond i reguł z logów (wcześniej wybierane
  było tylko pierwsze znalezione pole, więc alerty Kibany nigdy nie były widoczne); alert hosta
  bez adresów jest opisywany hostem, kontem, procesem i technikami reguły, a nie przepływami.
- **LAB (klon GOAD, Kibana 9.5.2, cała pętla na żywo):**
  1. 188 wbudowanych reguł Elastica (Windows + Defend: poświadczenia, persystencja, rozpoznanie)
     włączonych w przestrzeni analityków; 7 scenariuszy ataków powtórzonych przez bramkę OGAR-a
     → 24 prawdziwe alerty (m.in. „LSASS Memory Dump Creation", „Windows Account or Group
     Discovery", „Enumeration of Administrator Accounts").
  2. Triage alertu o zrzucie LSASS (`mission from-alert`): werdykt „prawdziwy", z kontem
     (`eddard.stark`), zdalną sesją SSH, `rundll32` + `comsvcs.dll` i plikiem zrzutu; luki
     (brak adresu źródłowego sesji, brak zdarzeń Sysmon 10) nazwane w raporcie.
  3. Inżynier detekcji z ustalenia: reguła ES|QL, Sigma zgodna, backtest 3 trafienia, wszystkie
     na ustaleniu.
  4. Publikacja: próba zapisu do przestrzeni analityków **odrzucona przez allowlistę**; zapis do
     dedykowanej przestrzeni `ogar` przez żądanie i zatwierdzenie — reguła jest tam, wyłączona,
     i nie ma jej w przestrzeni `default`. Klucz zapisu działa tylko w `space:ogar`.
  5. Emulacja powiązana z regułą (Atomic T1003.001 na `castelblack`), `emulation verify`:
     **DETECTED**, 1 trafienie. Przegląd detekcji: 100% kandydatów z instrukcją triage
     i z wykrytą emulacją.
- **Niesprawdzone:** informacja zwrotna analityka o alertach reguły OGAR-a (reguła jest
  wyłączona, więc alertów nie generuje — to celowe), awans reguły do przestrzeni analityków
  (czynność człowieka w Kibanie), triage alertów sieciowych w tym labie (brak sondy).

## Playbooki huntów w formacie skilli — 2026-11-27

Decyzja: [ADR-021](adr/ADR-021-playbooki-huntow.md).

- Pakiet `ogar.playbooks`: format `SKILL.md` (nagłówek zgodny ze standardem skilli, pola OGAR-a
  pod `metadata.ogar`), loader z limitami, dobór przez program po technice ATT&CK, dostępnych
  zestawach danych i profilu intencji, wstawienie do promptu workera z pominięciem zapytań
  o pola, których w środowisku nie ma. Ślad w zdarzeniach misji, intencji i raporcie.
  CLI `ogar playbook list | show | check`. Konfiguracja `playbooks.enabled | path |
  max_per_intent`.
- Biblioteka: 9 playbooków dla technik domeny Windows (zrzut LSASS, rozpoznanie AD, zaplanowane
  zadanie, konto lokalne, klucz Run, usuwanie kopii w tle, zakodowany PowerShell, kerberoasting,
  password spraying), pisanych pod faktyczne pola telemetrii Defenda i dziennika Security.
- **LAB — pomiar na golden huntach GOAD** (6 huntów × 2 przebiegi, Qwen 3.5 27B, te same dane):

  | | bez playbooków | z playbookami |
  |---|---|---|
  | zaliczone | 12/12 | 12/12 |
  | wywołania narzędzi workera | 408 | 463 |
  | w tym `find_events` / ręczny ES\|QL | 138 / 74 | 183 / 71 |
  | nieudane wywołania narzędzi | 27 | 38 |
  | suma średnich czasów huntów | 628 s | 668 s |

  Playbooki były dobierane poprawnie (25 zastosowań, właściwy playbook do techniki). **Mierzalnej
  korzyści nie ma:** trafność była maksymalna już bez nich, ręcznego ES|QL nie ubyło, a model
  wykonywał podpowiedziane zapytania dodatkowo, nie zamiast własnych (+13% wywołań, +6% czasu).
  Pojedyncze hunty różnią się w obie strony (zrzut LSASS 123 → 97 s, rozpoznanie AD
  138 → 173 s), przy dwóch przebiegach to mieści się w rozrzucie. Ten zestaw nie rozstrzyga, czy
  playbooki pomagają tam, gdzie model sam nie wie, czego szukać (kerberoasting, password
  spraying) — takich scenariuszy w labie jeszcze nie było.

## Ataki w klonie GOAD, hunty na prawdziwych śladach, inwentaryzacja z AD — 2026-11-27

- **Scenariusze ataków przez bramkę zatwierdzeń.** `ogar emulation scenario` (żądanie niezwiązane
  z kandydatem detekcji — prawda podstawowa dla huntów), runner SSH bezpieczny dla Windows (test
  jedzie jako jeden argument base64, więc cytowanie `cmd.exe` go nie zmienia), przełącznik
  `emulation.allow_elevation` (domyślnie wyłączony).
  **LAB (odizolowany klon GOAD, Windows Server 2019):** 11 testów Atomic Red Team zażądanych,
  zatwierdzonych i wykonanych przez SSH na `kingslanding`, `winterfell` i `castelblack`:
  T1018 (nltest), T1069.002 i T1087.002 (net group / net user /domain, ADSISearcher), T1201,
  T1135, T1053.005 (schtasks), T1136.001 (konto lokalne), T1003.001 (zrzut LSASS przez
  `comsvcs.dll`), T1547.001 (klucz Run). Ślady są w telemetrii Defenda. **Niezrobione:** hosty
  z Windows Server 2016 (`meereen`, `braavos`) — serwer OpenSSH tam nie wystartował; techniki
  Kerberos (kerberoasting, AS-REP) — wymagają narzędzi spoza katalogu wbudowanego.
- **Golden hunty na prawdziwej telemetrii** (`evals/golden_goad.yaml`, 6 huntów; Qwen 3.5 27B).
  Pięć pozytywnych (rozpoznanie AD, zrzut LSASS, zaplanowane zadanie, konto lokalne, klucz Run):
  **5/5 potwierdzone z właściwym hostem**, 14–23 zapytań i ok. 100–120 s na hunt.
  Negatywny (usuwanie kopii w tle — nic takiego nie wykonano): bez inwentaryzacji
  „nierozstrzygnięta"; po imporcie inwentaryzacji 1 z 2 przebiegów dał **fałszywe „potwierdzona"**.
- **Błąd OGAR-a znaleziony tym huntem:** ściąga ES|QL w prompcie podawała `LOCATE(substr, f)`,
  a funkcja przyjmuje `LOCATE(tekst, podciąg)`. Model pisał `LOCATE("vssadmin", pole) > 0`, co
  dla pustej linii poleceń zwraca 1 — i „znalazł" 53 procesy systemowe na wszystkich hostach.
  Ściąga poprawiona; guard odrzuca teraz `LOCATE` z literałem jako pierwszym argumentem
  i polem jako drugim (`guard/policy.py::check_esql_pitfalls`). Po poprawce hunt negatywny:
  3/3 bez fałszywego potwierdzenia.
- **Inwentaryzacja hostów z Active Directory** (`backends/directory/computers.py`,
  `dco/directory_sync.py`, `inventory.directories` w konfiguracji, `ogar inventory sync`,
  zadanie `inventory_sync` w API): odczyt obiektów komputerów kontem tylko do odczytu, konta
  wyłączone i nieaktywne są pomijane, nieudany odczyt nie kurczy inwentaryzacji, kontrolery
  domeny trafiają jako **propozycje** faktów. **LAB (trzy domeny GOAD przez tunel SSH):** 5
  komputerów, 3 kontrolery, pokrycie telemetrią 5/5; hunt negatywny przestał być
  „nierozstrzygnięty z powodu nieznanej inwentaryzacji".
- **Dedykowana przestrzeń Kibany `ogar`** w labie: klucz zapisu OGAR-a działa tylko w niej.
  Zapis reguły do tej przestrzeni nie był jeszcze wykonany.

## Źródła i operacje z UI, pilotaż na klonie GOAD — 2026-11-27

Decyzja: [ADR-020](adr/ADR-020-zrodla-i-operacje-z-ui.md).

- **Źródła w UI** (`services/sources.py`, tabela `source`, migracja 0011): dodawanie i edycja
  (adres, rotacja klucza, CA, Kibana, Arkime, środowisko, włącz/wyłącz), sekrety szyfrowane
  kluczem instancji (`services/secretbox.py`), wersja i audyt każdej zmiany, przeładowanie
  połączeń bez restartu, sprawdzenie połączenia przed zapisem i na żądanie. Źródła z pliku
  zostają i są tylko do odczytu. API nie zwraca sekretów.
- **Operacje w UI:** kreator (dane wybierane z tego, co źródło faktycznie ma), „Szybka
  operacja", okno ruchome „ostatnie N dni" (`Scope.window_days`), zmiana zakresu przez leada
  z uzasadnieniem i historią (`operation.scope_change` w audycie).
- **Klauzule** domyślnie niewidoczne w interfejsie (`ui.classification_marks`); pole zostaje
  w danych.
- **LAB (przeglądarka, klaster labowy GOAD):** sprawdzenie połączenia na źródle z pliku (18
  zestawów danych, propozycja `logs-*`), dodanie źródła w UI z kluczem i CA, edycja adresu na
  nieosiągalny (czytelny błąd, zapis po potwierdzeniu), wyłączenie; operacja z kreatora, szybka
  operacja, zmiana zakresu z historią; brak banera na 11 ekranach. **TEST:** role (admin/lead)
  w nowych elementach, tryb z włączonymi klauzulami, wersja angielska.
- **Znane:** przeładowanie połączeń jest per proces; przez API nie da się usunąć zapisanego CA;
  opis okna w historii zakresu przychodzi z serwera po angielsku.

**Środowisko pilotażowe (poza repozytorium, na Proxmoxie właściciela)**

- Pięć pełnych klonów GOAD (trzy kontrolery domen, dwa serwery, snapshot `purple2-ready`)
  w odizolowanej sieci oraz maszyna z Elasticsearch, Kibaną i Fleet Server 9.5.2. Agenty
  Elastic na klonach odinstalowane i zainstalowane od nowa z zapisem do labowego Fleet;
  polityka: `system` (Security, System), `windows` (Sysmon, PowerShell) i **Elastic Defend
  w trybie samego zbierania** (wszystkie zdarzenia, ochrony wyłączone).
- Wnioski zapisane po drodze: oryginalne agenty GOAD raportują do chmury właściciela, więc klon
  bez izolacji wysyłałby tam zdublowane dane; klon z napędem cloud-init został przy pierwszym
  starcie przemianowany na nazwę maszyny (psuje kontroler domeny) — klony trzeba uruchamiać
  bez tego napędu; Defend przepięty na inny Fleet trzymał starą konfigurację — pomogła dopiero
  czysta reinstalacja.
- **LAB — pierwszy hunt na prawdziwej telemetrii** (Defend, Sysmon, Security, PowerShell z pięciu
  hostów Windows; Qwen 3.5 27B): 27 zapytań ES|QL, 1 odrzucone, 5 błędnych wywołań narzędzi.
  Potwierdzona hipoteza o zakodowanym PowerShellu uruchamianym zdalnie przez WinRM na wszystkich
  pięciu hostach, z kontami i łańcuchem procesów — była to faktyczna administracja labem
  prowadzona z maszyny z Elastikiem. Hipoteza o narzędziach rozpoznania AD nierozstrzygnięta
  (brak takich zdarzeń, niepełna inwentaryzacja hostów).

## Logowanie (konta lokalne, LDAP/AD) i emulacja na żywo — 2026-11-27

Decyzja: [ADR-019](adr/ADR-019-konta-lokalne-i-ldap.md) (właściciel: konta lokalne + możliwość
podpięcia LDAP/AD).

- **Konta lokalne i sesje.** `services/accounts.py`: hasła `scrypt`, logowanie `POST /api/login`
  → token sesji używany jak token API, `POST /api/logout`, blokada nazwy po 5 nieudanych próbach,
  jednakowa odpowiedź i czas dla złej nazwy i złego hasła, audyt każdego logowania i odmowy.
  Migracja 0010 (`user_account`, `login_session`). Tokeny API działają jak dotąd.
- **LDAP / Active Directory** (`api.ldap`, `backends/directory`): wiązanie bezpośrednie albo
  wyszukanie kontem tylko do odczytu, rola z grup, konto lokalne ma pierwszeństwo, niedostępny
  katalog to osobny błąd (503), a nie „złe hasło". Konfiguracja odrzuca `ldap://` bez StartTLS.
- **LAB (OpenLDAP w labie, profil `ldap`; ten sam obraz w testach integracyjnych):** logowanie
  przez API trzech użytkowników katalogu — analityk, lead (wygrywa wyższa grupa), osoba spoza
  zmapowanych grup (odmowa z jasnym komunikatem); złe hasło; wylogowanie; zatrzymany katalog →
  503 i wpis `directory_unavailable` w audycie. Próby wstrzyknięcia w nazwie (filtr, DN), puste
  hasło, niezaufany certyfikat przy StartTLS i LDAPS — odrzucone.
  **Błąd znaleziony próbą na żywo:** prawdziwy serwer zgłasza złe hasło wyjątkiem, którego kod
  nie obsługiwał, więc każde złe hasło wyglądało jak „katalog niedostępny" — atrapa katalogu
  w testach jednostkowych tego nie pokazywała. Poprawione; pilnuje tego test integracyjny.
  **Niesprawdzone:** prawdziwe Active Directory (UPN, `sAMAccountName`, grupy zagnieżdżone),
  udane połączenie LDAPS z zaufanym certyfikatem (lab ma tylko samopodpisany).
- **LAB (Active Directory — GOAD, DC `sevenkingdoms.local`, Windows Server):** logowanie przez
  API OGAR-a kont domenowych w obu trybach (UPN `{username}@domena` oraz wyszukanie po
  `sAMAccountName` kontem do odczytu), rola z grup (`Lannister` → analityk, `Domain Admins` →
  admin, najwyższa wygrywa), złe i puste hasło, nieznany użytkownik, wzorce i wstrzyknięcia
  w nazwie — odrzucone. **LDAPS i StartTLS z weryfikacją certyfikatu** wobec CA domeny: działa;
  bez CA albo po adresie IP — odmowa. **Błąd znaleziony na AD:** konta bez atrybutu
  `userPrincipalName` (logowanie niejawnym UPN) nie były odnajdywane po zalogowaniu — wpis jest
  teraz szukany po UPN albo `sAMAccountName`. Po próbie maszyna wyłączona i cofnięta do stanu
  sprzed testu.
- **Grupy zagnieżdżone, grupa podstawowa i las z wieloma domenami** (uzupełnienie ADR-019).
  Pomiar na GOAD potwierdził, że `memberOf` ich nie widzi, a kontroler domeny głównej nie zna
  grup użytkownika domeny potomnej. Dodane: `group_resolution: token_groups` (rola z atrybutu
  `tokenGroups`, grupy jako DN albo SID) i `api.ldap_realms` (katalog wybierany po sufiksie nazwy
  logowania); podążanie za odesłaniami LDAP jest wyłączone.
  **LAB (GOAD: `sevenkingdoms.local` + domena potomna `north`):** użytkownik w grupie tylko
  przez zagnieżdżenie (`Baratheon` ⊂ `Remote Desktop Users`): `memberof` → brak roli,
  `token_groups` → rola, w obu trybach wiązania; grupa podstawowa `Domain Users` → rola; najwyższa
  rola wygrywa między grupą bezpośrednią, zagnieżdżoną i podstawową; nieistniejąca zmapowana
  grupa jest pomijana. Użytkownik domeny potomnej: rola przez grupę swojej domeny (DN i SID)
  oraz przez **grupę uniwersalną z domeny głównej zmapowaną przez SID** (grupa utworzona na czas
  testu; zadziałało po wymuszeniu replikacji — sama replikacja w tym labie nie nastąpiła przez
  25 minut). Logowanie przez API OGAR-a: `stannis.baratheon` → analityk, `tywin.lannister` →
  viewer, `jon.snow@north…` → lead, `arya.stark@north…` → analityk; `jon.snow` bez sufiksu —
  odmowa. Po próbie obie maszyny wyłączone i cofnięte do stanu sprzed testu.
  **Niesprawdzone:** zaufanie między lasami (GOAD ma trzeci, osobny las — nie był uruchamiany),
  `token_groups` przez LDAPS (TLS sprawdzony wcześniej tylko w trybie `memberof`).
- **Etykieta „znany kontekst" przy werdykcie** (uzupełnienie ADR-016): fakt nadal nie zmienia
  werdyktu, ale przy hipotezie „potwierdzonej", której ustalenia mają przypięte aktywne fakty,
  raport i UI pokazują, które to fakty. Liczy to program. **LAB:** raport misji o skanowaniu
  przebudowany — etykieta wskazuje fakt o stacji administratora 192.0.2.200.
- **Emulacja: katalog Atomic Red Team i runner SSH — z TEST na LAB.**
  `scripts/fetch_offline_bundle.sh --with-atomics | --atomics-only` pobiera same definicje testów
  (YAML, bez binariów; commit zapisany w `atomics/COMMIT`). OGAR wczytał 1938 testów z 353
  technik. `lab/setup_emulation_ssh.sh` stawia cel emulacji dostępny przez SSH z przypiętym
  kluczem hosta. Test Atomic T1082 „Hostname Discovery" (`hostname`) zażądany dla hosta
  `lab-victim-ssh`, zatwierdzony, wykonany przez SSH (kod wyjścia 0, wynik w akcji); host spoza
  allowlisty odrzucony. Caldera nadal niezaimplementowana — Atomic Red Team pokrywa potrzebę.

## Praca codzienna z UI, profil zasobu, operacje, reguły progowe — 2026-11-27

Decyzje: [ADR-017](adr/ADR-017-koszt-misji.md), [ADR-018](adr/ADR-018-profil-zasobu.md).

**Uruchamianie pracy z UI (kierunek D)**

- API zadań w tle: `POST /api/operations/{id}/jobs` (`ioc_sweep`, `baseline`, `detection`),
  lista i szczegóły zadania, zdarzenia `job.started`/`job.finished`, wiersze audytu na starcie
  i końcu, najwyżej 2 zadania naraz na operację. Rejestr jest w pamięci procesu (restart gubi
  listę, nie skutki). `POST …/detections/{kandydat}/publish` tworzy wyłącznie żądanie akcji
  czekające na zatwierdzenie. `GET …/findings?review=…` — ustalenia operacji z ostatnią oceną.
- UI: „Uruchom sweep IOC" (Wywiad), „Oblicz baseline" (Pulpit), „Utwórz detekcję" (panel
  ustalenia), „Publikuj…" (Detekcje), lista zadań w górnym pasku z wynikami, zakładka „Ustalenia
  do oceny" na ekranie Misji z filtrem wg oceny. Wybór źródła tylko przy wielu źródłach.
- **LAB (przeglądarka):** prawdziwy sweep IOC (6 wskaźników, 14 zapytań, 8 trafień) i baseline
  uruchomione przez API, wyniki obejrzane w panelu zadań; okna dialogowe, zakładka ustaleń,
  błąd zadania przy braku klucza SIEM. **TEST:** zadanie detekcji, publikacja, limit 409,
  rola viewer w nowych elementach.
- `GET …/detections` zwraca 502 z powodem zamiast 500, gdy SIEM jest niedostępny.

**Profil zasobu (kierunek I)** — ADR-018

- `dco/asset_profile.py`, narzędzie workera `asset_profile`, CLI `ogar baseline asset-compute |
  asset-show | asset-diff`. Bez profilu referencyjnego narzędzie nie nazywa niczego nowym.
- **LAB:** referencja `ws-07` z okna sprzed incydentu, porównanie z całym oknem operacji:
  nowe procesy `OneDriveUpdater.exe` ×61 i `whoami.exe`, nowy proces nadrzędny
  `powershell.exe`, nowy cel `203.0.113.7` ×60 — dokładnie podłożony scenariusz, bez udziału
  modelu. **TEST:** narzędzie workera w misji, wiele źródeł, droga `_search`.

**Zespół i operacje (kierunek E, bez logowania zewnętrznego)**

- Jedna misja — jeden proces prowadzący (`hunt/lease.py`, blokada doradcza PostgreSQL).
  **LAB (Postgres w testcontainers):** drugi silnik dostaje odmowę, zwolnienie po wyjściu.
- `GET /metrics` w formacie Prometheusa: misje, zapytania wg wyniku, akcje, użycie modelu wg
  roli, fakty, zadania; same agregaty, bez treści w etykietach. **LAB:** 57 serii na labie.
- `scripts/backup.sh`, `scripts/restore.sh` (baza + dowody, sumy kontrolne, odtwarzanie tylko
  do pustej bazy). **LAB:** kopia labu (118 tys. węzłów, 2234 obiekty dowodów) odtworzona do
  pustej bazy tymczasowej; liczby wierszy zgodne, wyzwalacz audytu działa po odtworzeniu.
- **Niezrobione:** logowanie przez OIDC/LDAP — wymaga decyzji właściciela (jaki dostawca
  tożsamości jest w sieci docelowej).

**Reguły progowe (kierunek F)**

- Trzecie narzędzie inżyniera detekcji, `propose_threshold_rule`: model podaje strukturę
  (dataset, filtry, grupowanie, próg, opcjonalnie liczbę różnych wartości, okno), program pisze
  KQL (`render_kql`) i regułę Kibany typu `threshold`, a backtest liczy tę samą strukturę przez
  `EventService` na obu drogach, dzień po dniu. To jedyny sposób na regułę „więcej niż N" na
  sondach, gdzie ES|QL jest zablokowany (EQL nie agreguje). Operatory tekstowe są odrzucane, bo
  KQL rozróżnia wielkość liter, a backtest nie — nie byłaby to ta sama reguła.
  **LAB:** (1) źródło na licencji Basic, droga `_search`: reguła „jedno źródło zewnętrzne, co
  najmniej 2 różne porty z listy" — backtest 1 trafienie, na ustaleniu; (2) beacon w labie
  głównym: kandydat progowy, żądanie publikacji, zatwierdzenie, **prawdziwa Kibana przyjęła
  regułę** typu `threshold` w przestrzeni `dev` (wyłączoną) i zwraca ją z tym samym KQL i progiem.
- **OpenSearch przez kopertę `_search`.** Wykonanie koperty przeniesione do wspólnego modułu
  `backends/search_envelope.py`; backend OpenSearch deklaruje `PPL` i `DSL`, a `EventService`
  na backendzie bez ES|QL zawsze wybiera kopertę. Narzędzia strukturalne, baseline i sweep
  działają więc także tam. **LAB (ES 9.3 i OpenSearch 2.19 w testcontainers):** 70 przypadków
  daje te same wiersze na obu silnikach. Jedna różnica: `composite` na OpenSearch liczy dokument
  raz na każde wystąpienie wartości liczbowej (`[7, 7, 300]` → 2 w kubełku 7); backend przelicza
  takie strony agregacją `filters` (test pilnuje, czy różnica nadal istnieje). **Znane:** na
  OpenSearch nie ma narzędzia do ręcznie pisanego PPL (`esql_query` zwraca tam jasny błąd),
  a przegląd alertów, inżynier detekcji i raporty nadal wysyłają ES|QL.
- **Niezrobione:** kolejne typy reguł poza progowymi (`new_terms`), Caldera (brak serwera
  Caldera w labie — nie dałoby się tego sprawdzić; decyzja właściciela).

**Koszt misji (kierunek G)** — ADR-017

- Pomiar: czas misji to generowanie tekstu (narzędzia 1–6 s, model minuty), a ok. 88% tokenów
  promptu to trafienia w cache. `cached_tokens` jest zapisywane (migracja 0009) i pokazywane
  w CLI, raporcie, API, UI i evalu (kolumna `new`).
- Limity długości w schematach narzędzi workera i plannera; intake może utworzyć najwyżej 3
  hipotezy (na żywo zdarzyło się 6 wariantów jednego zachowania → 555 tys. tokenów).
- **LAB (golden hunty, Qwen 3.5 27B):** mediany tekstów spadły o 30–60% (podsumowanie workera
  978 → 392 znaki, uzasadnienie werdyktu 876 → 381, obserwacja 489 → 282); suma średnich czasów
  11 huntów z baseline 1162 s → 957 s (−18%); 8 z ok. 330 zapisów przekroczyło limit i kosztowało
  dodatkową turę. Zaliczone 22/24; dwa niezaliczone hunty powtórzone po 3 razy: 6/6, więc to
  rozrzut między przebiegami, nie regresja. Baseline evalu nie został nadpisany.

## Domknięcie kierunków A–C próbami na żywo — 2026-11-27

Cztery pozycje oznaczone wcześniej jako niesprawdzone. Trzy z nich znalazły błędy.

- **Pola wielowartościowe w ES|QL — błąd w głównej drodze zapytań od Etapu 1.** Operatory ES|QL
  (`==`, `!=`, `IN`, `LIKE`, `<`, `CIDR_MATCH`) dla pola z kilkoma wartościami dają `null`, więc
  `WHERE` po cichu pomijał takie dokumenty. Na danych labu `event.type == "connection"` zwracało
  480 z 1831 zdarzeń; dotyczy też `event.category`, odpowiedzi DNS, `related.*`. Renderer ES|QL
  (`find_events` i pozostałe narzędzia strukturalne, `first_seen`, sweep IOC) używa teraz form
  o znaczeniu „którakolwiek wartość": `MATCH(pole, wartość)`, `MV_MAX`/`MV_MIN`, `LIKE` na
  `MV_CONCAT` — jak droga `_search`. Szczegóły i koszt: uzupełnienie ADR-015. Sweep IOC w ES|QL
  dopasowuje teraz poddomeny dla całej partii (wcześniej tylko dla pierwszych 40 domen).
  Prompt ES|QL uprzedza model o tej pułapce przy ręcznie pisanych zapytaniach. **LAB:** test
  parytetu na ES 9.3 ma 23 nowe przypadki z polami wielowartościowymi (72 łącznie); `MATCH`
  sprawdzony także przez CCS. Grupowanie było zgodne w obu językach — zapis w ADR-015 poprawiony.
- **Detekcja na źródle innym niż główne — inżynier pisał regułę dla złego źródła.** Bez
  `--source` wybierał źródło główne, choć dowody ustalenia pochodziły z innego: reguła trafiała
  w puste indeksy i backtest ją odrzucał. Teraz domyślne źródło wynika z zapytań stojących za
  ustaleniem (`detection/engineer.py::_evidence_source`). Tam, gdzie reguła musi być w EQL,
  model dostaje ściągę EQL zamiast ściągi ES|QL (`prompts/backends/elastic_eql.md`) — bez niej
  Qwen 27B nie złożył poprawnego zapytania w 12 krokach. **LAB:** operacja z dwoma źródłami
  (lab główny + klaster na licencji Basic jako źródło dodatkowe), misja o skanowaniu: 8 zapytań
  kopertą, ustalenie na `sonda02`; kandydat reguły EQL ze źródłem `basic`, backtest 4 trafienia,
  wszystkie na ustaleniu; żądanie zapisu do Kibany dla źródła bez Kibany odrzucone z jasnym
  komunikatem. **Niesprawdzone:** zapis reguły do drugiej, osobnej Kibany (lab ma jedną).
- Sigma z `pole|all: [a, b]` dla dokładnych wartości (nigdy nie pasuje) jest odrzucana przez
  kontrolę spójności; zauważone w tej samej próbie.
- **UI:** akceptacja propozycji faktu (fakt aktywny, autor = akceptujący, `proposed_by`
  zachowane) i widok roli viewer (przyciski zapisu nieaktywne; API odpowiada 403 na akceptację,
  odrzucenie i dodanie faktu, 401 bez tokenu). **LAB (przeglądarka).**
- **Wpływ faktu na werdykt.** Eval `neg-host-schtasks-envwide` z faktem i bez, po poprawce
  obcinania: 6/6. Dodatkowy eksperyment parowany (hipoteza wprost o `inventory.ps1`, 3 przebiegi
  na wariant): blok `KNOWN ASSETS` trafia do wyników narzędzi, ustalenia cytują fakt i porównują
  dane z oczekiwanym zachowaniem (w tym wskazują odstępstwa: rodzic `cmd.exe`, nieregularny
  interwał), fakt jest przypięty do ustalenia. **Werdykt hipotezy nie zmienia się** (3/3
  „potwierdzona" w obu wariantach), a ważność ustalenia o skrypcie była `info`/`low` także bez
  faktu. To zgodne z ADR-013 (fakt jest kontekstem, nie wyłączeniem); czy fakt ma móc zmieniać
  werdykt, jest decyzją właściciela.

## Gotowość do pilotażu: sondy bez ES|QL, wiele sond, Arkime per sonda — 2026-11-27

Decyzje: [ADR-015](adr/ADR-015-zapytania-bez-esql-i-arkime-per-sonda.md).

**Droga zapytań bez ES|QL (koperta `dsl`)**

- `analytics/query_builder.py`: `EventQuery` — jeden opis zapytania, dwa renderery
  (`render_esql`, `render_dsl`). `backends/elastic`: wykonanie koperty przez `_search`
  (wiersze, grupy przez stronicowane `composite` z sortowaniem po liczności w programie,
  statystyki), okno czasu dokleja backend. **LAB (ES 9.3 w testcontainers):** 49 przypadków
  daje te same wiersze w ES|QL i w kopercie (`tests/integration/test_dsl_parity.py`).
- `guard/dsl_inspect.py`: allowlista koperty klucz po kluczu (skrypty, pola runtime, `terms`
  lookup, inne agregacje → `rejected_denylist`); nieznane pole odrzuca guard, bo `_search` po
  niezmapowanym polu zwraca zero trafień zamiast błędu. **TEST.**
- Narzędzia workera (`find_events`, `beacon_stats`, `dns_stats`, `long_connections`,
  `timeline_around`, `process_tree`, `first_seen`, `pivot_community_id`) same wybierają drogę:
  ustawienie `siem.elastic.remote_query` (`auto` | `esql` | `search`), w `auto` wynik sondy z
  discovery, a przy odmowie licencyjnej w trakcie — powtórka kopertą. `esql_query` na sondzie
  bez ES|QL zwraca błąd wskazujący narzędzia strukturalne.
- Discovery sprawdza na każdym zdalnym klastrze obie drogi (`esql`, `search`), równolegle
  (8 naraz). Hipoteza o danych leżących tylko na sondzie bez ES|QL **może** już zostać odrzucona,
  jeśli droga `search` tam działa; bez niej — jak dotąd `inconclusive` + luka.
- **LAB, prawdziwa odmowa licencyjna:** nowy klaster `centrala-basic-es` (licencja Basic,
  `lab/setup_ccs_basic.sh`) z sondami `sonda02`, `sonda03`. Discovery: `esql: blocked`,
  `search: ok` na obu. Misja „skan portów / SSH z 192.0.2.0/24": 12 zapytań kopertą, 0 odrzuconych,
  0 prób ES|QL wysłanych do klastra; skan potwierdzony na `sonda02`, brute force SSH odrzucony
  na podstawie danych (3 długie sesje z jednego adresu), z luką o braku alertów Suricaty.
- **LAB, droga wymuszona (`remote_query: search`)** na klastrze głównym z trzema sondami: misja
  o beaconingu — 19 zapytań kopertą bez odrzuceń; beacon 10.10.1.23 → 203.0.113.7:80 przypisany
  do `sonda01`, proces `OneDriveUpdater.exe` na `ws-07` z telemetrii hostowej klastra głównego.
- Błąd znaleziony przez próbę na żywo: `pivot_community_id` na drodze `search` padał na limicie
  12 pól (limit dotyczył też narzędzi wewnętrznych). Poprawione (`max_show`), z testem na pełnym
  zestawie pól i ponowną próbą na labie.
- Różnica zakresu względem ES|QL: pola wyłącznie tekstowe są w kopercie odrzucane (ADR-015).

**Wiele sond**

- Lab: trzy sondy z **różnymi** danymi (`lab/setup_ccs.sh`, `lab/ccs_copy.py --name`): beacon i
  tunel DNS tylko na `sonda01`, skan portów i SSH tylko na `sonda02`, `sonda03` to ruch tła w
  innym segmencie (adresy przemapowane, Community ID przeliczone). Dane klastra głównego bez zmian.
- Podgląd środowiska w prompcie skraca się sam: każdy alias raz, stany tylko odbiegające od
  „połączony", rozbicie datasetu na 5 największych klastrów, sondy o tym samym opisie w jednej
  linii. **LAB:** 30 zdalnych klastrów (`lab/scale_remotes.sh 30`, wszystkie wskazują na jedną
  sondę) — discovery 4 s, 60 węzłów sond, podgląd 2145 znaków w 19 liniach.
- `ogar sensor set --name '*' --cluster 'sonda1?'` — opis wielu sond jednym poleceniem
  (wzorce `*`, `?`); każda zmieniona sonda ma własny wiersz audytu. **LAB.**

**Arkime per sonda (ADR-015 §3)**

- `sources.<nazwa>.network.sensors.<alias>` — dodatkowe instancje Arkime przypisane do zdalnych
  klastrów źródła (alias sprawdzany wyrażeniem regularnym; sekrety z `OGAR_..._SENSORS_<ALIAS>_..`,
  literówka w zmiennej bez `url` jest odrzucana, nie tworzy Arkime pod domyślnym adresem).
  `network.arkime` nadal obsługuje dane lokalne źródła.
- `NetworkService`: każda metoda z `source=` przyjmuje `cluster=`. Alias poza zakresem operacji →
  `rejected_scope`; brak instancji dla (źródło, klaster) → odrzucenie z nazwą klastra, **nigdy**
  zapytanie do innej instancji. Wiersz ledgera zapisuje instancję w kolumnie `target`
  (`arkime` albo `arkime@<alias>`; bez migracji — kolumna była pusta dla zapytań sieciowych).
- Skąd pochodzi przepływ: `METADATA _index` (ES|QL) / `_index` w `fields` (koperta); backend
  Elastic czyta `_index` z trafienia, nie z `fields`; `dsl_inspect` dopuszcza go tylko w
  `fields`. `pivot_community_id` pyta Arkime każdego klastra, na którym widziano przepływ (max 3,
  lokalny pierwszy, osobny wiersz ledgera na każde zapytanie); klaster bez Arkime → jedna linia
  „no Arkime is configured for cluster X", bez zapytania. Bez zdarzeń SIEM i z klastrami w
  zakresie żadne Arkime nie jest pytane. Zakres bez klastrów zdalnych działa jak dotąd.
- Narzędzia `arkime_*` dostają opcjonalne `cluster` tylko, gdy w zakresie jest Arkime sondy;
  prompt dostaje jedną linię `PCAP (Arkime): ...`. `/api/environments` zwraca
  `network_clusters` (same aliasy), UI pokazuje je przy kolumnie Arkime. CLI: `--cluster` w
  `action packet-hunt` i `action hunt-status`; `tag-sessions` grupuje sesje po klastrze.
- Poprawka limitu `show`: `render_dsl`/`render_esql` mają `max_show`; narzędzia wewnętrzne
  (`pivot_community_id`, `timeline_around`, `process_tree`, `long_connections`) przekazują
  długość własnej listy, `find_events` zostaje przy 12. Test z wszystkimi `PIVOT_FIELDS`.
- **TEST:** `tests/unit/test_arkime_per_sensor.py`. **LAB:** pivot z jedną instancją Arkime
  zarejestrowaną jako Arkime `sonda01` (zmienne środowiskowe), operacja `pilot-search`, obie drogi
  (ES|QL i `remote_query: search`): beacon 10.10.1.23 → 203.0.113.7 pyta Arkime lokalne i `sonda01`
  (lokalne, bo zdarzenie endpointowe z `ws-07` leży w klastrze głównym), przepływ widoczny tylko
  na `sonda02` daje „no Arkime is configured for cluster sonda02" i zero zapytań do Arkime.

**Arkime per sonda**

- `network.sensors.<alias>` — instancje Arkime przypisane do zdalnych klastrów źródła; ledger
  zapisuje, którą zapytano (`arkime` / `arkime@<alias>`, bez migracji). Narzędzia `arkime_*` i
  `ogar action packet-hunt|hunt-status` dostają `cluster` tylko tam, gdzie takie instancje są.
- `pivot_community_id` czyta z trafień SIEM (`_index`, obie drogi zapytań), na której sondzie
  przepływ zarejestrował Zeek/Suricata, i pyta Arkime tej sondy; brak instancji = komunikat, bez
  odpytywania innej. Zdarzenie z hosta o tym samym Community ID nie wskazuje żadnego Arkime.
- Operacje bez zdalnych klastrów wysyłają te same zapytania co dotąd.
- **LAB** (jedyne Arkime labu zarejestrowane dodatkowo jako Arkime sondy `sonda01`): pivot dla
  beacona pyta `arkime@sonda01` i zapisuje PCAP; pivot dla przepływu widzianego tylko na
  `sonda02` zgłasza brak Arkime i nie wysyła nic. Na obu drogach zapytań. **Tylko TEST:** kilka
  różnych instancji Arkime naraz (lab ma jedną), `--cluster` w CLI, zawężenie do zdarzeń sond
  (dodane po próbie na labie).
- Nadal tylko Arkime źródła: sweep IOC (`cti/sweep.py`).

**Testy:** 31 (wybór drogi) + guard koperty + renderer + Arkime per sonda; parytet 49 przypadków
na prawdziwym ES. ruff i mypy --strict czyste.

## Detekcje, baseline, alerty, emulacja i sweep IOC per źródło — 2026-11-27

Domknięcie ADR-013/015: to, co dotąd pytało tylko źródło główne i tylko w ES|QL.

- `services/events.py` (`EventService`): wybór drogi ES|QL / koperta `_search` wyjęty z workera;
  korzystają z niego sweep IOC, baseline DCO i przegląd alertów.
- **Sweep IOC:** każde źródło z zakresu osobno; na sondach bez ES|QL kopertą; Arkime per instancja
  (źródła i każdej sondy), trafienie nazywa instancję. Arkime źródła jest pomijane, gdy zakres
  operacji nie ma lokalnych wzorców indeksów (poprawka po próbie na labie).
- **Baseline DCO:** sekcje liczone per źródło, porównanie źródło do źródła; zapis operacji
  jednoźródłowych bajt w bajt jak dotąd.
- **Detekcje:** kandydat ma `source` (bez migracji); sonda zapytania, backtest, weryfikacja
  emulacji i writer Kibany idą do tego źródła (`ogar detection create --source`). Dla celów, gdzie
  ES|QL przez klastry jest zablokowany, inżynier dostaje polecenie pisania EQL, a reguła ES|QL jest
  odrzucana przed sondą. Źródło bez Kibany: publikacja odmawia przy zgłoszeniu.
- **LAB (klaster z licencją Basic, sondy `sonda02`, `sonda03`):** `ogar baseline compute` — 8
  zapytań kopertą, 0 odrzuconych; `ogar cti sweep` — 18 zapytań kopertą, 0 odrzuconych, brak
  trafień zgodnie z danymi (beacon jest tylko na `sonda01`, poza zakresem).
- **Tylko TEST (40 testów):** detekcje na źródle innym niż główne, reguła EQL zamiast ES|QL,
  writer Kibany per źródło, baseline wieloźródłowy, sweep kilku instancji Arkime.
- Zostaje globalne: allowlista space'ów Kibany i klucz zapisu; raporty DCO i pokrycie liczą
  kandydatów łącznie; kandydat z ustalenia znalezionego na innym źródle domyślnie trafia na główne.

## Ocena ustaleń i propozycje faktów — UI i próby — 2026-11-27

- UI: ocena ustalenia (etykieta, okno z werdyktem, uzasadnieniem i propozycjami faktów), stany
  „proponowany"/„odrzucony" w Wiedzy z akceptacją i odrzuceniem, lista ocen, podmioty `process`
  i `domain`, licznik propozycji w nawigacji. **LAB (przeglądarka):** ocena ustalenia z propozycją
  faktu, odrzucenie propozycji z powodem. **Niesprawdzone:** akceptacja propozycji z UI, widok
  roli viewer.
- **Błąd znaleziony próbą na żywo:** blok `KNOWN ASSETS` był doklejany na końcu wyniku narzędzia
  i przy długich wynikach obcinała go pętla agenta — fakt znikał dokładnie wtedy, gdy danych było
  dużo. Teraz stoi zaraz po linii nagłówka. Dotyczyło wszystkich faktów od ADR-013.
- **Eval z faktem** (`neg-host-schtasks-envwide` bez faktu i z faktem o `inventory.ps1`, po 2
  przebiegi, Qwen 3.5 27B): 4/4 zaliczone. Fałszywy alarm z poprzedniej regresji **nie powtórzył
  się także bez faktu**, więc ta próba nie pokazuje wpływu faktu; została wykonana przed poprawką
  obcinania. Mechanizm ma testy jednostkowe.
- Propozycje faktów z oceny nie podsuwają już ścieżek URL jako procesów. Znane: nazwy sond
  bywają podsuwane jako hosty.

## Ocena ustaleń i propozycje faktów (backend) — 2026-11-27

Decyzja: [ADR-016](adr/ADR-016-ocena-ustalen-i-propozycje-faktow.md). Tylko backend; UI później.
Weryfikacja: **TEST** (mock LLM, SQLite; migracja 0008 w górę i w dół oraz trigger tylko-dopisywania
na prawdziwym Postgresie).

- **Ocena ustalenia:** tabela `finding_review` (tylko dopisywana, trigger jak w `audit_log`),
  `ReviewService.review_finding` (tylko człowiek), `reviews_for`, `list_reviews`. Klucz to
  `finding_match_key` w obrębie środowiska, więc ocena przechodzi do późniejszych misji.
  Raport (PL/EN) pokazuje ocenę przy ustaleniu. Cykliczny hunt i ponowne uruchomienie misji
  (`diff_missions`) pokazują ustalenia ocenione jako fałszywy alarm / oczekiwane w osobnej
  grupie `known_findings` (kto, kiedy, dlaczego), nie wśród nowych; `confirmed` tylko adnotuje.
  Ocena niczego nie wycisza i nie trafia do żadnego promptu.
- **Podmioty faktów `process` i `domain`:** `process` po nazwie bazowej bez ścieżki, całe słowo,
  bez wielkości liter; `domain` dokładnie albo jako sufiks po granicy etykiety (wymaga kropki).
  Jedna skompilowana alternacja na rodzaj (cache po zestawie nazw), czas liniowy w rozmiarze tekstu.
- **Propozycje faktów:** `asset_fact.status` (`active` / `proposed` / `rejected`), `proposed_by`,
  `source_ref`, `decided_by`, `decided_at`, `decision_reason`. `propose_fact`, `accept_fact`
  (tylko człowiek; autor = akceptujący), `reject_fact`. Fakt, który nie jest `active`, nigdy nie
  jest kontekstem (dopasowanie, `KNOWN ASSETS`, `Finding.context_facts`, intake/planner).
  Źródła: z oceny (`draft_fact_from_finding`, analityk wybiera szkice) i od agenta na zamknięciu
  misji (kandydaci wybiera kod, jedno wywołanie LLM na kandydata, do 5 na misję;
  `knowledge.propose_facts`, domyślnie włączone; błąd nigdy nie psuje misji).
- **API:** `POST /api/operations/{op}/findings/{finding}/review`, `GET .../fact-drafts`,
  `GET /api/environments/{env}/reviews`, `GET .../facts?status=`, `POST .../facts/{id}/accept|reject`;
  ustalenia w `hunt-nodes` i w szczegółach misji mają obiekt `review`. **CLI:** `ogar finding
  review|list|drafts`, `ogar asset fact list --status`, `accept`, `reject`.
- **Golden hunty:** opcjonalne `facts:` w przypadku (wstawiane jako aktywne przed przypadkiem,
  odwoływane po nim, także po błędzie), nowy przypadek `neg-host-schtasks-envwide-fact` (tag `knowledge`).
- **Nie zrobiono:** jednoliniowa informacja o ocenie w kontekście intake/planner (wymaga
  osobnego wyszukiwania ocen po encjach zlecenia; ocena celowo nie jest wskazówką dla modelu).

## Nowy interfejs WWW — 2026-11-26

Decyzje: [ADR-014](adr/ADR-014-frontend.md) (zastępuje ADR-005), projekt: [UX.md](UX.md).

- **UI napisane od zera** (`src/ogar/web/`): moduły ES bez kroku budowania i bez zależności,
  Cytoscape usunięty; graf huntu to własny układ warstwowy (węzły jako przyciski, krawędzie SVG).
  Motyw ciemny (domyślny) i jasny z jednego pliku tokenów, teksty PL/EN, routing po `#/…` —
  każdy obiekt (misja, węzeł, wiersz ledgera, akcja, kandydat, technika) ma adres.
- **Ekrany:** operacje, pulpit operacji, misje, misja (Hunt / Graf / Ledger / Ślad agentów /
  Raport / Czat), ledger z filtrami (status, źródło, misja, niepełne klastry), kolejka akcji
  z pełnymi parametrami i bramką zatwierdzeń, detekcje (walidacja, backtest, emulacja,
  artefakty), macierz pokrycia ATT&CK w czterech warstwach, środowisko (źródła, zdalne
  klastry, sondy, pokrycie hostów), wiedza (fakty i zasoby; dodaj / odwołaj fakt), wywiad
  (fokus, raporty CTI, IOC), raporty (misji, SITREP, końcowy, AAR), jakość (golden hunty
  względem baseline'u, hunty cykliczne).
- **Luki są wynikiem także na ekranie:** fiolet jest zarezerwowany dla braku widoczności
  (luka, niepełny klaster, atrybut sondy `unknown`, brakujące hosty) i nigdy nie wygląda jak
  „odrzucona"; każdy stan ma kolor, ikonę i etykietę.
- **Klawiatura:** paleta poleceń (`Ctrl+K`), `g` + litera, `j`/`k`/`Enter`/`Esc`, `/`, zakładki
  `[` `]` i `1…6`, pomoc pod `?`. Akcje zapisujące nie mają skrótów jednoklawiszowych.
- **API — wyłącznie nowe odczyty:** `GET /api/session`, `/api/operations/{id}/summary`,
  `/hunt-nodes`, `/inventory`, `/events`, `/intel`, `/schedules`, `/coverage/layers`,
  `/reports/{sitrep|final|aar}` (rola `analyst`; buduje raport jak CLI), `/api/ledger/{id}`,
  `/api/missions/{id}/diff`, `/api/artifacts/{sha256}` (tylko tekst), `/api/evals`; ledger
  operacji dostał filtry i `deep_link` do Kibany (adres z danymi logowania nie jest zwracany);
  `coverage` — parametr `limit`. Pliki UI idą z `Cache-Control: no-cache`, żeby po aktualizacji
  paczki przeglądarka nie mieszała wersji modułów.
- **Testy:** `tests/unit/test_api_ui.py` (nowe endpointy, RBAC, filtry) i
  `tests/unit/test_web_static.py` (zero adresów zewnętrznych, zero wstrzykiwania HTML, kolory
  tylko w `tokens.css`, zgodność kluczy i zmiennych PL/EN, komplet ekranów, komplet tokenów w
  obu motywach). `scripts/web_i18n_keys.py` pokazuje brakujące i nieużywane klucze.
- **Weryfikacja: LAB (tylko odczyt)** — każdy ekran w obu motywach na danych labu (zrzuty w
  `docs/assets/ui/`), przejście z klawiatury trzech głównych zadań, okno 1280 px i 820 px,
  stan pusty, stan „API niedostępne", strumień SSE misji w stanie `open`. **Tylko TEST:**
  zapisy z UI (decyzja o akcji, fakt, notatka, trop, nowa misja, czat) i generowanie raportów
  operacji — na labie celowo niewykonywane; aktualizacja misji faktycznie biegnącej.

## Po Etapie 7 — wiele źródeł i środowisk w jednej instancji — 2026-11-26

ADR-013, krok (b).

- **Źródła i środowiska — LAB.** `sources:` (połączenie SIEM z własnym kluczem i CA, opcjonalnie
  Kibana i Arkime) i `environments:` (zestaw źródeł ze źródłem głównym) w konfiguracji; stare
  pliki bez tych sekcji działają bez zmian jako źródło `default`. Klucz per źródło:
  `OGAR_SOURCES__<NAZWA>__SIEM__ELASTIC__API_KEY`. Zakres operacji wymienia wzorce per źródło
  (`ogar operation create -i … --source-index sonda=filebeat-*`); guard sprawdza cel względem
  wzorców adresowanego źródła, ledger ma kolumnę `source` (migracja 0007), budżety zapytań
  liczą się łącznie po wszystkich źródłach.
- Na labie (klaster główny + klaster-sonda jako drugie połączenie): discovery po obu źródłach,
  dataset obecny na obu to jeden węzeł z licznikami per źródło; `FROM logs-*` na źródle `sonda`
  odrzucone (`rejected_scope`), nieznane źródło odrzucone, stare operacje działają. Misja po
  obu źródłach: ok. 22 zapytania do centrali i 24 do sondy, każde z jawnym źródłem, bez
  pomyłek co do źródła.
- Narzędzia workera ustalają źródło z datasetu (jedno źródło → automatycznie, kilka → wymagany
  argument `source`); przy jednym źródle argument w ogóle nie istnieje, prompty bez zmian.
- **Sprawdzenie ES|QL na zdalnych klastrach.** Discovery wykonuje próbne zapytanie (dry-run,
  bez danych) do każdego połączonego zdalnego klastra i zapisuje `esql: ok | blocked | unknown`.
  Zablokowany klaster jest oznaczony w przeglądzie środowiska, odrzucenie dostaje podpowiedź, że
  to limit licencji, a hipoteza, której dane leżą wyłącznie tam, nie może być `refuted`.
  Zmierzone na ES 9.3.0: centrala Basic → blokada; centrala trial + sonda Basic → działa
  (dokumentacja Elastica mówi o Enterprise po obu stronach; Platinum nie sprawdzono). Na labie
  `sonda01` = `ok`; ścieżka `blocked` ma tylko testy. Wyjątek od zasady 6: discovery woła
  `backend.validate` bezpośrednio (tylko dry-run), test architektury to dopuszcza.
- **Regresja: golden hunty 11 × 2 na `eval-4` — 21 z 22.** Odrzucenia 21 z 295 zapytań (7%).
  Jedyny niezaliczony przebieg to fałszywy alarm modelu, nie skutek przebudowy: w scenariuszu
  „zaplanowane zadania w całym środowisku" worker uznał cykliczne `inventory.ps1` (szum tła
  labu) za wzorzec zadania i zapisał ustalenie.

Ograniczenia: detekcje, baseline, alerty i emulacja używają wyłącznie źródła głównego (po
wszystkich chodzą discovery i sweep IOC); Arkime per źródło ma tylko testy (lab ma jedną
instancję); oba źródła labu mają te same dane; fragment promptu o języku zapytań pochodzi od
źródła głównego; UI pokazuje źródła tylko w linii zakresu.

## Po Etapie 7 — zdalne klastry, wiedza o środowisku, jakość detekcji — 2026-11-26

Projekt: ADR-013. Zrobiony krok (a): zdalne klastry na jednym źródle i wiedza o środowisku.
Krok (b) — wiele źródeł i środowisk w jednej instancji — jeszcze nie.

- **Zdalne klastry (CCS) jako sondy — LAB.** Lab ma drugi klaster Elasticsearch (`sonda-es`,
  alias `sonda01`, profil compose `ccs`, `lab/setup_ccs.sh`). Discovery zapisuje zdalne klastry,
  liczbę dokumentów każdego datasetu per klaster i sondy powiązane z klastrem. Zakres
  `sonda01:filebeat-*` działa, cel `other:filebeat-*` jest odrzucany.
- **Niepełny wynik blokuje `refuted` — LAB.** OGAR żąda metadanych CCS i zapisuje w ledgerze
  (`incomplete_clusters`), które klastry nie odpowiedziały. Przy zatrzymanej sondzie zapytanie
  ES|QL po centrali i sondzie wraca jako `ok` z `incomplete: ["sonda01"]`. Misja „brute force
  SSH" przy wyłączonej sondzie: 10 z 15 zapytań oznaczonych jako niepełne, obie hipotezy z
  automatyczną luką `sensor_visibility: sonda01`, żadna nie została odrzucona.
- **Licencja:** ES|QL między klastrami wymaga licencji Enterprise (na Basic Elasticsearch
  odpowiada błędem licencji). W labie włączono 30-dniowy trial. EQL i `_search` między
  klastrami działają na Basic, ale narzędzia analityczne workera są dziś pisane w ES|QL —
  wdrożenie bez Enterprise potrzebuje dla celów zdalnych ścieżki bez ES|QL (nie ma jej).
- **Model zaufania w labie:** certyfikatowy, tryb proxy, `skip_unavailable: true`. W tym modelu
  klucz API nie daje się ograniczyć do jednego aliasu — robi to zakres operacji.
- **Wiedza o środowisku — LAB (jedna próba).** Tabele `asset` i `asset_fact` na poziomie
  środowiska; `ogar asset fact add|list|revoke`, `ogar asset list|show|import`, API. Discovery
  zasila zasoby. Dopasowanie robi kod (host, IP, CIDR, konto). Fakty trafiają do wyników
  narzędzi (`KNOWN ASSETS`), do zlecenia misji i do raportu; ustalenie zapisuje identyfikatory
  pasujących faktów. Fakt jest kontekstem: niczego nie filtruje i nie zmienia werdyktu.
  Na żywo: fakt „192.0.2.200 = jump_host" pojawił się w 7 krokach misji.
- **Jakość detekcji (TEST, bez próby na modelu).** Bramka zgodności Sigma z regułą Elastic
  (pola, najbardziej selektywne warunki, typ źródła logów; po nieudanej poprawce Sigma jest
  odrzucana, reguła zostaje). Sygnatura Suricaty deklaruje zakres `indicator` / `behaviour`,
  kod sprawdza nagłówek i sam dopisuje zdanie o zakresie. Notatka `low_recall`, gdy alertów
  jest wyraźnie mniej niż znanych zdarzeń. „2 alerty zamiast 180" z demo było wadą backtestu:
  odtwarza PCAP z najwyżej 5 sesji jednego przepływu (pełny PCAP daje 60, po jednym na
  przepływ). Raport misji scala powtórzone linki Arkime i opisuje liczby przy dowodach.

Ograniczenia: stan połączenia zdalnego klastra w przeglądzie środowiska pochodzi z ostatniego
discovery (aktualny jest dopiero znacznik przy zapytaniu); discovery nie usuwa węzłów po
odłączonych klastrach; OpenSearch nie raportuje statusu per klaster; Arkime nadal jeden na
instancję; `facts_for` czyta wszystkie fakty środowiska przy każdym wywołaniu (bez pomiaru
przy dużej skali); golden hunty nie były puszczane na zakresie ze zdalnym klastrem; po
restarcie kontenera sondy połączenie proxy nie wraca samo (skrypt rejestruje je ponownie).

## Po Etapie 7 — próby na żywo tego, co miało tylko testy — 2026-11-26

Każdy punkt niżej był dotąd **TEST**. Próby na żywo znalazły błędy w czterech z pięciu obszarów.

- **GitLab: merge request i issue — LAB.** GitLab CE 19.6.2 na osobnej VM, projekt
  `soc/detection-rules`, token projektu z rolą Developer. Misja z alertu Suricaty → kandydat
  sygnatury → `ogar detection publish` → przed zatwierdzeniem 0 MR-ów w GitLabie → po
  `ogar action approve` MR nr 1: gałąź `ogar/<id>-…`, trzy pliki (reguła, opis triage, wynik
  backtestu), etykieta `DE::Budowa`, `main` nietknięty. **Znalezione:** executor issue nie miał
  żadnego wywołującego — doszło `ogar detection issue` (etykieta etapu cyklu życia, też za
  bramką zatwierdzenia); issue nr 1 utworzone na żywo. **Ograniczenie:** ponowna publikacja
  tego samego kandydata kończy się błędem „gałąź już istnieje" (akcja `failed`, nic nie
  nadpisuje); aktualizacji istniejącego MR nie ma.
- **TLS do Elasticsearch — LAB** (osobny kontener ES 9.3.0 z HTTPS i własnym CA). Z poprawnym
  `ca_path` działa; bez CA, z obcym CA i przy niezgodnej nazwie hosta połączenie jest
  odrzucane. **Poprawki:** ostrzeżenie w logu przy `verify_tls: false`; wspólny `tls_verify`
  (koniec z przestarzałą formą httpx); klient LLM dostał `verify_tls` / `ca_path`, których nie
  miał. Test integracyjny `tests/integration/test_tls.py` (6 przypadków). Klienci Kibany,
  GitLaba i Arkime: opcje przeczytane w kodzie, bez próby z prawdziwym TLS.
- **Paczka offline — LAB (częściowo).** `scripts/fetch_offline_bundle.sh` uruchomiony naprawdę:
  2,1 GB, 8 obrazów, 70 kół, ATT&CK 20.1, sumy SHA-256 i `verify.sh`. **Poprawki:** skrypt
  pobierał obrazy i koła dla platformy hosta (na Macu: arm64) — teraz `--platform`, domyślnie
  linux/amd64; w paczce brakowało koła samego `ogar`; ścieżka offline w `Dockerfile` wskazywała
  nieistniejący katalog. Instalacja z paczki w kontenerze amd64 z `--network none` przeszła
  (`ogar --help`, parsowanie STIX). Nie sprawdzono: `ogar attack load` do bazy offline,
  uruchomienia obrazów Elastic/Zeek/Suricata/Arkime na maszynie amd64.
- **Arkime Hunt — LAB.** Nie dało się go w ogóle zamówić (executor bez wywołującego) i nie
  działał (brak nagłówka `x-arkime-cookie`). Doszły `ogar action packet-hunt` i
  `ogar action hunt-status`; akcja czeka na zatwierdzenie. Na labie: 180 sesji do hosta C2,
  ciąg `/api/v1/checkin`, przeszukane 180, trafione 120. Zadanie skończyło jako `paused`
  z błędem „node down": 60 sesji należy do starego importu pod inną nazwą węzła (wada danych
  labu). Lab: `ARKIME__cronQueries` na viewerze i `lab/arkime_enable_hunt.sh` (uprawnienie
  `packetSearch`). Zadań Hunt OGAR nie usuwa ani nie anuluje (denylista).
- **Hunty cykliczne — LAB.** Demona nie ma: jest `ogar schedule run-due` wołane z crona albo
  profilu compose (ADR-010). **Błędy:** dwa nakładające się wywołania odpalały tę samą misję
  dwa razy (teraz slot jest zajmowany przed startem); harmonogram nie zostawiał wierszy audytu;
  SIGTERM zabijał przebieg bez zwolnienia slotu. Na żywo: przebieg z przesuniętym oknem 24 h,
  diff względem poprzedniego, brak ponownego odpalenia po restarcie. **Ograniczenia:** diff
  porównuje ustalenia po tytule, a tytuły różnią się między przebiegami modelu, więc to samo
  znalezisko bywa pokazane jako „nowe" i „zniknęło"; misja przerwana SIGTERM-em zostaje w
  stanie `running` (do dokończenia przez `ogar mission resume`); najkrótszy interwał to 1 h.

- **Demo etapów 2–7 jednym ciągiem — LAB** (świeża operacja, bez ponownego ładowania danych).
  Etapy 2, 3, 4, 6 i 7 przeszły: misja z alertu z przypisaniem procesu, sygnatura Suricaty i
  reguła Elastic (wyłączona, space `dev`), CTI z PDF i sweep IOC, emulacja z wykryciem (6
  trafień), pamięć, ponowny przebieg z diffem, serwer MCP. **Etap 5 się wyłożył:** raport
  końcowy i paczka przekazania kończyły się `KeyError: 'host_coverage'` — rekomendacje nie znały
  rodzaju luki dodanego w ADR-011. Naprawione, test obejmuje teraz każdy rodzaj luki; oba
  raporty wygenerowane na żywo. Skrypt: `| head` przy `pipefail` zabijał etap 4.
- **Ponowna publikacja kandydata aktualizuje MR** zamiast kończyć się błędem: commit na
  istniejącą gałąź (tylko zmienione pliki), istniejący otwarty MR jest zwracany. Sprawdzone na
  żywym GitLabie dla niezmienionej treści (nadal 1 MR, 1 commit); ścieżka ze zmienioną treścią
  ma tylko testy. Klient GitLaba dostał allowlistę: wyłącznie GET/HEAD/POST na gałęzie, pliki,
  commity, MR-y i issue jednego projektu.
- **Diff huntów cyklicznych** dopasowuje ustalenia po technikach i encjach, nie po tytule
  (**TEST**; bez ponownej próby na modelu).

Znane wady jakości wykryte przez demo, nienaprawione:
- plik Sigma towarzyszący regule Elastic bywa niezgodny z samą regułą (przykład: reguła na
  `zeek.http` i ścieżkę check-in, a Sigma na dowolne połączenie na port 80) — nic nie sprawdza
  zgodności Sigma z zapytaniem;
- sygnatura Suricaty bywa węższa niż jej opis (zaszyty adres docelowy);
- raport misji potrafi podać różne liczby alertów dla tego samego przepływu i powtórzyć link;
- ekstrakcja CTI z tego samego PDF dała raz 6, raz 8 technik.

Nadal tylko **TEST**: embeddingi (na hoście modelu nie ma modelu embeddingów), runner SSH i
Atomic Red Team, eksport DOCX, etap 1 w ramach `scripts/demo_stages.sh`, profil compose
`scheduler`.

## Po Etapie 7 — karty pól i zapytania strukturalne — 2026-11-26

**LAB — golden hunty na Qwen 3.5 27B, 11 × 3, operacja `eval-4`** (nowy punkt odniesienia w
`evals/baseline.json`): **33 z 33 zaliczonych**.

| Miara (33 misje) | Przed (`eval-3`) | Po (`eval-4`) |
|---|---|---|
| Zaliczone | 32 | 33 |
| Zapytania wysłane do backendu | 598 | 472 |
| Odrzucone przez walidację | 120 (20,1%) | 26 (5,5%) |
| Błędne wywołania narzędzi (zanim cokolwiek poszło do backendu) | 28 | 44 |
| Tokeny łącznie | 6,21 mln | 6,40 mln |
| Czas łącznie | 3508 s | 3487 s |

Porównanie nie jest czyste: między przebiegami zmieniły się jednocześnie narzędzia workera
**i** dane labu (patrz niżej), więc różnicy nie da się przypisać jednej zmianie.

- **Przyczyny odrzuceń zmierzone w ledgerze** (325 odrzuceń z trzech przebiegów `eval-3`): 58%
  to zgadnięte nazwy pól, 14% to zapytania budowane przez nasz własny `find_fields` (pola
  `flattened`), reszta to dialekt ES|QL. Szczegóły i decyzje: ADR-012.
- **Karta pól datasetu.** Discovery próbkuje do 200 najnowszych dokumentów każdego datasetu i
  zapisuje w `DataSource.fields` nazwy pól, które faktycznie niosą wartości (same nazwy, bez
  treści). Worker dostaje je w prompcie jako `FIELDS WITH DATA`. Elastic, OpenSearch i backend
  pamięciowy; test kontraktowy przechodzi na obu silnikach (job integracyjny).
- **`find_events` zamiast `stack_values`.** Filtry strukturalne, ES|QL buduje
  `analytics/query_builder.py` z typów `field_caps`. Sprawdzone osobno: 23 z 23 wygenerowanych
  zapytań przyjętych przez Elasticsearch labu. W evalu: 143 wywołania, 13 zatrzymanych przez
  budowniczego (nieznane pole, zła wartość) bez wiersza w ledgerze.
- **`find_fields`** odpowiada z karty, bez zapytania; 82 wywołania, zero odrzuceń (wcześniej 45).
- **Pusty wynik na pustym polu** dostaje dopisek, że nie dowodzi braku zdarzeń.
- Zostało 26 odrzuceń, wszystkie z ręcznie pisanego `esql_query` (288 wywołań — worker nadal
  sięga po nie dwa razy częściej niż po `find_events`).
- Tokeny bez poprawy (+3%): karty wydłużają prompt mniej więcej o tyle, ile oszczędzają
  powtórki. Dwa scenariusze przekroczyły tolerancję tokenów względem starego punktu odniesienia
  (`no-visibility-smb-lateral` +79%, `neg-net-ssh-bruteforce` +28%) — mają teraz więcej danych
  do przejrzenia.

**Dane labu (kierunek 5).**
- PCAP: ruch przychodzący z 192.0.2.0/24 — 8 klientów HTTP/HTTPS do serwera DMZ, 3 zwykłe
  sesje SSH jednego administratora, 5 prób na zamknięte porty. Dotychczasowe przepływy bez
  zmian (ten sam zbiór pakietów). Brute force SSH: 3/3 `refuted` (było 2/3).
- Hosty: Sysmon 3, 11, 13, 22 oraz logowania Security 4624/4625 (nowy dataset
  `windows.security`); 1665 zdarzeń zamiast 528. Zdarzenie rejestru odpowiadające podłożonemu
  `reg.exe` na ws-11.
- Ograniczenia: zdarzenia hostów nie są zsynchronizowane z przepływami w PCAP-ie; ładunki
  TLS/SSH to losowe bajty; nadal brak kontrolera domeny i prawdziwego agenta.

## Po Etapie 7 — wiarygodność werdyktów — 2026-11-26

**LAB — golden hunty na Qwen 3.5 27B, 11 scenariuszy × 3 powtórzenia** (trzeci przebieg, po
poprawkach; punkt odniesienia w `evals/baseline.json`): **32 z 33 zaliczonych**.

| Grupa | Wynik |
|---|---|
| 6 pozytywnych (beaconing, DNS, PowerShell, LSASS, klucz Run, czyszczenie dzienników) | 18/18, recall 1.0 |
| Brak widoczności / telemetrii (SMB east-west, schtasks w całym środowisku, Kerberoasting) | 9/9 `inconclusive` + luka, zero `refuted` |
| Negatywne z oczekiwanym `refuted` (schtasks na ws-01, brute force SSH) | 5/6 |

Misja trwa średnio 59–187 s i zużywa 100–321 tys. tokenów; walidacja odrzuca 20% zapytań
(120 z 598).

Co wyszło w praniu:
- **Dwa obejścia reguły widoczności znalezione przez eval** (drugi przebieg: 19/22) i zamknięte
  w kodzie — kierunek `any` przy sondzie jednokierunkowej oraz zawężenie hipotezy do hostów,
  które akurat raportują (opis w ADR-011, „Uzupełnienie").
- Jedyny niezaliczony przebieg: brute force SSH skończył się `inconclusive`, bo w PCAP-ie labu
  nie ma ani jednego połączenia przychodzącego, więc model uznał, że sonda może nie widzieć ruchu
  do wewnątrz. To wada danych labu, nie modelu.
- Dane hostów obejmowały 2 godziny z 4-dniowego okna i model słusznie odmawiał `refuted`;
  `lab/seed_host_events.py --span-hours 40` rozkłada szum tła na całe okno.
- **Podpowiedzi naprawcze nie dały mierzalnego efektu**: odsetek odrzuconych zapytań 21% przed
  i 20–21% po. Zostają w kodzie, ale koszt odrzuceń trzeba obniżyć inaczej (szablony zapytań).
- CI na GitHub Actions: ruff, mypy, testy; job integracyjny (Postgres, Elasticsearch,
  OpenSearch) przechodzi — w tym agregacje hostów z discovery na obu silnikach.

Legenda przy punktach poniżej bez zmian; „**TEST**" oznacza tu brak osobnej próby poza evalem.

- **Podpowiedzi naprawcze dla odrzuconych zapytań (**TEST**).** Nowy `guard/hints.py` (`repair_hint`): tabela regex → jedna krótka wskazówka po angielsku (nieznana funkcja ES|QL → poprawny idiom, agregat poza `STATS`, konflikt typów, nieznana kolumna, grupowanie, dataset użyty jako indeks, rzutowanie typów, `LIKE`, błędy parsera). Wskazówka trafia do agenta jako linia `HINT:` (`QueryOutcome.hint` → `render_outcome`, `rows()` w narzędziach workera, inżynier detekcji, MCP); `reject_reason` w ledgerze i audyt bez zmian, decyzje guarda nietknięte. Punkt odniesienia z laba: 154 z 701 zapytań odrzuconych przez walidację przed tą zmianą; efekt do zmierzenia na labie. Testy: `tests/unit/test_guard_hints.py`.
- **Widoczność hostów (ADR-011).** `refuted` wymaga widoczności każdej modelowanej rodziny
  źródeł: sond sieciowych (pominięte `traffic` = `any`, już nie omija sprawdzenia) i agentów
  endpointowych (`DataSource.reporting_hosts`, węzeł `host_inventory`, `Hypothesis.hosts`,
  nowy rodzaj luki `host_coverage`). Discovery zapisuje hosty raportujące; `EnvOverview` pokazuje
  linię `HOST COVERAGE`; `propose_hypothesis` przyjmuje opcjonalne `hosts`.
- CLI: `ogar inventory import|show` (txt lub CSV z kolumną `host`/`name`; audyt importu).
- `find_fields` z datasetem liczy dokumenty z wartością per pole i oznacza `EMPTY` pola
  zmapowane, lecz nigdy niewypełnione; przy odrzuconym zapytaniu wraca do listy bez wypełnienia.
- Hunty cykliczne zachowują `hosts` hipotezy. Archiwum operacji niesie `host_inventory`.
- Testy: nowy `tests/unit/test_host_visibility.py`, asercja kontraktowa na `host_names`
  (pamięć; Elastic/OpenSearch w `-m integration` — nieuruchamiane).
- **Harness golden huntów jako bramka jakości (**TEST**).** `ogar eval` ma `--repeat N`,
  `--tag`, `--baseline`, `--save-baseline`, `--no-compare`; agregat per hunt (pass rate, recall,
  tokeny średnio/min/max, zapytania, odrzucenia, czas, wymuszone zamknięcia, błędy) i porównanie
  z `evals/baseline.json` (regresja: niższy pass rate, brak huntu bazowego w przebiegu bez
  filtrów, tokeny >25% powyżej bazy — te ostatnie jako ostrzeżenie, ale kod wyjścia nadal 1).
  Każdy nieudany przebieg wypisuje powody (`HuntScore.reasons`); nowe pole `expect_gap_kinds`.
- 11 huntów (było 5): negatywne (brute force SSH, schtasks w całym środowisku i na ws-01),
  luka (Kerberoasting) oraz dwa nowe pozytywne (klucz Run, czyszczenie dzienników). Dane lab:
  `lab/seed_host_events.py` sadzi reg.exe (ws-11) i wevtutil (srv-02); `lab/inventory.txt`
  (hosty bez agenta) importuje `scripts/demo_stages.sh prepare`. Baseline powstanie dopiero
  z przebiegu na labie.

## Etap 7 — Operacjonalizacja

- **Drugi SIEM: OpenSearch (PPL).** Testy kontraktowe sparametryzowane dialektem przechodzą na
  prawdziwym Elasticsearch i OpenSearch (18/18) — **LAB**. Inspektor PPL w guardzie.
- Hunty cykliczne: okno czasowe misji, `mission rerun`, `mission diff`, `schedule add|run-due` —
  re-run + diff **LAB**; harmonogram **TEST**.
- Pamięć huntów (leksykalnie lub embeddingi + pgvector), używana przez intake — recall leksykalny
  **LAB**; ścieżka embeddingów **TEST** (na hoście modelu nie ma modelu embeddingów).
- Serwer MCP (`ogar mcp`): 5 narzędzi; wywołany prawdziwym klientem MCP po stdio — **LAB**.
- RBAC (tokeny, role viewer/analyst/lead/admin), nagłówki bezpieczeństwa, `ogar serve` z TLS,
  wiązanie operacji ze środowiskiem — **TEST** (TLS nieuruchamiany).
- Eksport DOCX raportów — **TEST**.

Ograniczenia: prymitywy analityczne workera generują ES|QL — na OpenSearch działają guard,
discovery i zapytania, ale nie pełna misja (ADR-009). Brak wbudowanego demona harmonogramu.

## Etap 6 — Walidacja i dojrzałość

- Emulacja wyłącznie na hostach z `emulation.hosts`, przez approval gate; testy w formacie Atomic
  Red Team (3 wbudowane, bezpieczne + opcjonalny katalog `atomics` z paczki offline); argumenty
  testów nie mogą zawierać metaznaków powłoki.
- **LAB:** beacon HTTP z kontenera-ofiary do „C2" w zamkniętej sieci labu → przechwycony ruch
  przez Zeek/Suricatę → `emulation verify`: reguła sieciowa **DETECTED**, reguła oparta na
  telemetrii endpointu **MISSED** (ofiara nie ma agenta — wynik poprawny).
- Detection Review (`detection review`, `/api/operations/{id}/detections`): etap lifecycle,
  walidacja, testy, backtest, emulacja, publikacja, alerty, TP/FP z feedbacku, czas od hipotezy.

Ograniczenia: runner SSH i katalog Atomic Red Team — **TEST**; Caldera niezaimplementowana;
weryfikacja SIEM tylko dla reguł Elastic. Liczba alertów jest widoczna tylko, gdy indeks alertów
jest w zakresie operacji (w labie: 0).

## Etap 5 — Tryb DCO

- Fazy z checklistami liczonymi z faktów, `operation status|advance`; key terrain i segmenty z CSV;
  baseline (9 sekcji) i diff z punktacją podbijaną przez key terrain; misje z anomalii.
- SITREP, raport końcowy, AAR, pakiet przekazania (ZIP).
- Eksport/import operacji z odciskiem treści. **LAB:** operacja z 2 misjami, 115 zapytaniami,
  89 obiektami dowodowymi, 7180 węzłami → import na drugiej, pustej instancji z własnym grafem
  ATT&CK: identyczny digest, drugi import nic nie dodaje.
- `mainagent` (czat HITL) w CLI, API i UI — **TEST**.

Ograniczenia: diff baseline'ów i misja z anomalii — **TEST** (lab ma jedno okno danych).
Praca zespołowa to atrybucja, przypisania tropów i role; nie ma blokad równoległej edycji.

## Etap 4 — CTI i pokrycie

- `extractor`: PDF/HTML/tekst/STIX/MISP → techniki (ID + nazwa sprawdzane z bundlem, dosłowny
  cytat sprawdzany z tekstem), aktorzy po nazwach/aliasach, IOC wyrażeniami regularnymi z
  obsługą defangu. **LAB:** raport PDF → 6/6 technik, APT28, 6 IOC w 40 s.
- Coverage engine + 4 warstwy ATT&CK Navigator + misje z luk — **LAB**.
- IOC sweep bez LLM (Elastic + Arkime), własny cykl życia wskaźników — **LAB**.
- Loader ATT&CK: komponenty danych wyprowadzane ze strategii detekcji (ATT&CK 20.1).

Ograniczenia: mapowanie komponent danych → telemetria to tabela słów kluczowych w kodzie
(`coverage/engine.py`), komponenty spoza niej są raportowane jako „nieocenione". Relewancja
aktora jest zero-jedynkowa. Domeny wycinane bez listy publicznych sufiksów.

## Etap 3 — Detection Engineering

- `detection_engineer`: reguła Elastic (ES|QL/EQL, TOML detection-rules + payload Kibany),
  sygnatura Suricata, Sigma (pySigma), triage guide, backtest z propozycjami wykluczeń.
- **LAB:** z findingu sieciowego powstała sygnatura Suricata (`suricata -T` w Dockerze, replay
  PCAP ataku z evidence store: 1 alert, baseline: 0) i reguła na `zeek.http`; z findingu
  hostowego (LSASS) reguła ES|QL + Sigma. Wszystkie 4 kandydaty trafiły na gałęzie lokalnego
  repo reguł, a reguła do Kibany — tylko do space `dev`, `enabled: false`, tylko po „Approve";
  space `default` odrzucony, w `default` 0 reguł.
- Opcje analityka: `--kind elastic|suricata`, `--hint`.

Ograniczenia: executor GitLab MR/issue — **TEST** (atrapa API; w labie nie ma GitLaba).
Backtest obejmuje okno operacji (lab: 4 dni, nie 30). Brak typów `threshold`/`new_terms`/KQL.

## Etap 2 — Arkime i korelacja sieć ↔ host

- Konektor Arkime przez API viewera (pola z API, auth digest/basic/nagłówek), guard dla zapytań
  sieciowych, eksport PCAP z limitami do evidence store, `pivot_community_id` z fallbackiem
  5-tuple, `net_session_ref`, deep linki, misje z alertów, actuator (tagowanie, Arkime Hunt).
- **LAB:** misja z alertu Suricaty → pivot po Community ID → logi Zeek, alerty Suricaty,
  zdarzenie endpointowe z procesem `OneDriveUpdater.exe` na `ws-07`, sesja Arkime (node + id),
  PCAP w evidence store, link do UI Arkime w raporcie; sesje otagowane w Arkime po „Approve".

Ograniczenia: Arkime Hunt (przeszukiwanie pakietów) — **TEST**. Profil `pcap` jest osobny od
`network` (ADR-007).

## Etap 1 — MVP „Hipoteza → Hunt → Raport"

- Klient LLM (OpenAI-compatible), pętla agentowa z walidacją i retry, parametry per rola;
  `mission_intake`, `planner`, `worker`, `reporter`; silnik zdarzeniowy; todolist;
  `conclude_hypothesis` z regułą widoczności sond; prymitywy: stacking, beaconing, DNS, długie
  połączenia; raport PEAK; UI bez builda (misje, przebieg na żywo, graf, ustalenia z dowodami,
  zapytania, raport, akcje i fazy); harness golden hunts (`ogar eval`).
- **LAB — golden hunts na Qwen 3.5 27B** (drugi przebieg, po poprawkach):

  | Hunt | Werdykt | Recall | Zapytania | Odrzucone | Tokeny | Czas |
  |---|---|---|---|---|---|---|
  | C2 beaconing (Zeek) | potwierdzona | 1.0 | 21 | 19% | 211 tys. | 6,6 min |
  | Tunelowanie DNS (Zeek) | potwierdzona | 1.0 | 21 | 19% | 187 tys. | 6,6 min |
  | Zakodowany PowerShell z Office | potwierdzona | 1.0 | 25 | 4% | 186 tys. | 4,2 min |
  | Dostęp do LSASS | potwierdzona | 1.0 | 43 | 30% | 334 tys. | 6,5 min |
  | Ruch boczny SMB (brak widoczności) | nierozstrzygnięta + luka; druga hipoteza odrzucona | — | 17 | 6% | 136 tys. | 4,7 min |

  Zero operacji zapisu. Wszystkie werdykty „potwierdzona" mają finding z łańcuchem
  obserwacja → ledger → dowód.

Jakość na lokalnym modelu — co wyszło w praniu:
- Model „myślący" potrafi zużyć cały limit tokenów na rozumowanie i nie zwrócić tekstu
  (reporter). Rozwiązanie: parametry per rola + automatyczne ponowienie bez rozumowania.
- Worker po trafnym wyniku narzędzia analitycznego „potwierdzał" go własnymi zapytaniami aż do
  wyczerpania kroków, bez findingu (pierwszy przebieg: tunelowanie DNS recall 0). Rozwiązanie:
  licznik kroków w wynikach narzędzi, tura wrap-up, limit intencji na hipotezę (ADR-007).
  Efekt: mniej więcej połowa zapytań i tokenów, recall 1.0 w czterech huntach detekcyjnych.
- 4–30% zapytań odrzuca dry-run (zmyślone funkcje ES|QL, np. `COUNT_IF`; aliasy będące słowami
  zastrzeżonymi). Guard to wyłapuje, ale kosztuje to kroki.
- Kilku workerów zapisuje ten sam wniosek innymi słowami — findingi o tych samych obiektach są
  teraz scalane.
- Ostatni hunt: hipoteza osadzona na telemetrii endpointowej została „odrzucona", choć agenci
  są tylko na części hostów. **Model widoczności obejmuje sondy sieciowe, nie pokrycie hostów
  agentami** — to luka do zamknięcia (propozycja: inwentarz hostów vs hosty raportujące);
  zamknięta w sekcji „Po Etapie 7 — wiarygodność werdyktów" (ADR-011, **TEST**).
- Misja trwa 4–7 minut i 140–330 tys. tokenów; równoległe misje na jednym vLLM wyraźnie się
  spowalniają.

## Etap 0 — Fundament (bez LLM) — 2026-11-25

### Dodane
- Szkielet repo: uv, ruff, mypy --strict, pytest, import-linter; `CLAUDE.md`, architektura,
  model danych, ADR-001..004.
- Konfiguracja `config.yaml` + `OGAR_*`; słownik klasyfikacji.
- Schemat bazy (Alembic 0001): `operation`, `graph_node`, `graph_edge`, `hunt_anchor`,
  `query_ledger`, `evidence_object`, `audit_log` (append-only przez trigger), rozszerzenie pgvector.
- Encja operacji z zakresem (ROE jako kod) i limitami zapytań.
- Interfejsy `SiemBackend` i `NetworkEvidenceBackend`, backendy in-memory, testy kontraktowe.
- Guard: inspekcja ES|QL, allowlista komend, zakres indeksów (w tym CCS) i okna czasowego,
  budżet, pre-check pól z podpowiedziami, dry-run, limit wierszy; query ledger; evidence store
  (sha256); deterministyczne streszczenia wyników.
- Backend Elastic (8.x/9.x): ES|QL, EQL, `field_caps`, discovery, odczyt reguł z Kibany,
  deep linki do Discover; transport z allowlistą (metoda, ścieżka).
- Loader ATT&CK STIX → threat graph; `validate_technique_id`.
- Discovery → environment graph: data streamy, źródła, pola, sondy, reguły; rozpoznanie
  Zeek/Suricata z danych; capability Community ID per źródło.
- Lab: `docker-compose.lab.yml` (Elasticsearch, Kibana, Filebeat, Zeek, Suricata, Arkime),
  generator syntetycznego PCAP, `lab/replay_pcap.sh`, `lab/make_api_key.sh`.
- `scripts/fetch_offline_bundle.sh`, `scripts/demo_stage0.sh`.
- CLI: `ogar db upgrade`, `operation create|list`, `attack load|check`, `discover`, `query`,
  `ledger list`. API: `/healthz`, odczyt operacji i ledgera.

### Zweryfikowane na labie (Elastic 9.3.0, Zeek LTS, Suricata 8.0.8, Arkime 5.8.2)
- Discovery wykrył 4 datasety Zeek i 1 Suricata, 2 sondy, Community ID w 4 z 5 źródeł.
- Zapytanie w zakresie → streszczenie + wiersz w ledgerze + dowód o zgodnym sha256.
- Indeks poza zakresem, okno poza operacją, `SHOW`, nieistniejące pole → odrzucone z wpisem
  w ledgerze i audycie. Zapis kluczem read-only → 403 po stronie klastra.

### Znane ograniczenia
- Walidacja pól ES|QL jest heurystyczna; rozstrzyga dry-run (ADR-004).
- `ecs_field` pochodzi z mapowań, nie z danych; brak krawędzi `contains_field`.
- Arkime: w labie działa import PCAP; konektor API viewera to Etap 2. Sesje Arkime nie mają
  w indeksie pola Community ID — do zbadania w Etapie 2 (viewer / fallback 5-tuple).
- KQL/Lucene niezaimplementowane; budżet liczy tylko zapytania wykonane (odrzucone nie).
- API bez uwierzytelniania (bind 127.0.0.1) — RBAC w Etapie 7.
