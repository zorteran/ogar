# UX i frontend OGAR

Decyzje projektowe interfejsu WWW (`src/ogar/web/`, serwowany przez `ogar serve`). Stos i jego
uzasadnienie: [ADR-014](adr/ADR-014-frontend.md).

## 1. Użytkownicy

| Kto | Jak pracuje | Czego potrzebuje |
|---|---|---|
| **Analityk SOC / hunter** | 8–12 h w przyciemnionym pomieszczeniu, szeroki monitor, klawiatura | gęste dane, szybkie przejście od werdyktu do zapytania i dowodu, zero ozdobników |
| **Lider huntu** (`lead`) | przegląda wyniki zespołu, zatwierdza akcje zapisujące | pełny kontekst decyzji na jednym ekranie, nic ukrytego za „pokaż więcej" |
| **Inżynier detekcji** | kandydat → walidacja → backtest → repozytorium | stan każdej reguły i dokładna treść artefaktów |
| **Osoba debugująca misję** | sprawdza, dlaczego agent zrobił to, co zrobił | ślad kroków, argumenty narzędzi, tokeny |

OGAR nie prowadzi reagowania. UI niczego nie blokuje, nie izoluje i tego nie sugeruje: jedyne
„wykonaj" w interfejsie to zatwierdzenie akcji z bramki (reguła, commit, tag sesji, emulacja).

## 2. Zadania główne

1. **Triage wyników misji** — ustalenia według wagi i luki telemetryczne obok siebie; luka jest
   wynikiem, nie przypisem.
2. **Od werdyktu do dowodu** — hipoteza → powód werdyktu → obserwacja → wiersz ledgera →
   podgląd dowodu (sha256) → link do Kibany/Arkime. Najwyżej trzy kroki z klawiatury.
3. **Decyzja o akcji** — zatwierdzić albo odrzucić oczekującą akcję, widząc wszystkie
   parametry tego, co zostanie wykonane.
4. **Co środowisko widzi, a czego nie** — sondy z atrybutami widoczności, zdalne klastry
   (połączony / niepełny / ES|QL zablokowany), pokrycie hostów.
5. **Wiedza o zasobach** — przejrzeć fakty („host X to skaner podatności") z autorem i datą,
   dodać, odwołać.
6. **Raporty** — przeczytać, pobrać.

## 3. Architektura informacji

```
┌ pasek klauzuli (tylko gdy `ui.classification_marks: true`; domyślnie go nie ma) ───────┐
├ pasek górny: logo · operacja ▾ · okruszki · na żywo · Źródła · Ctrl+K · PL/EN · rola ──┤
│ szyna        │ widok                                              │ szuflada szczegółów │
│ nawigacji    │ (nagłówek, filtry, tabela / drzewo / graf)         │ (wiersz, węzeł,     │
│              │                                                    │  dowód, akcja)      │
└──────────────┴────────────────────────────────────────────────────┴─────────────────────┘
```

Wszystko poniżej poziomu „Operacje" dzieje się w kontekście jednej operacji (zakres jako kod).

| Ekran | Adres | Co na nim jest |
|---|---|---|
| Operacje | `#/` | karty operacji: faza, środowisko, okno czasu, wzorce per źródło; przyciski „Nowa operacja”, „Szybka operacja”, „Źródła” |
| Źródła | `#/sources` | źródła instancji pogrupowane wg środowiska: adres, klucz i CA (zapisany / brak), Kibana, Arkime, wersja i autor zmiany; dodaj, edytuj, wyłącz, sprawdź połączenie (sekcja 5c) |
| Pulpit operacji | `#/o/<op>` | faza i checklista, zakres per źródło (okno ruchome „ostatnie N dni” albo dwie daty, dozwolone akcje, „Zmień zakres”) i historia zakresu, liczniki (hipotezy wg werdyktu, ustalenia wg wagi, luki wg rodzaju, ledger wg statusu), akcje oczekujące, sondy i klastry ze stanem, pokrycie hostów, ostatnie zdarzenia |
| Misje | `#/o/<op>/missions?tab=findings&review=` | zakładki: **Misje** (tabela z licznikami werdyktów, ustaleń i luk; nowa misja) i **Ustalenia do oceny** (kolejka ustaleń całej operacji z filtrem oceny; przy zakładce liczba nieocenionych) |
| Alerty | `#/o/<op>/alerts?st=&v=&k=&q=&g=<ref>` | kolejka triage alertów (ADR-022, sekcja 5d); skrót `g w` |
| Misja | `#/o/<op>/m/<id>?tab=…&n=<węzeł>` | zakładki: **Hunt** (drzewo hipoteza → intencja → obserwacja, ustalenia, luki, tropy), **Graf** (SVG), **Ledger**, **Ślad** agentów, **Raport**, **Czat**; szuflada węzła z dowodem |
| Ledger | `#/o/<op>/ledger?status=&source=&mission=&incomplete=&q=&row=` | każde zapytanie: status, źródło, niepełne klastry, powód odrzucenia, dowód, link do Kibany |
| Akcje | `#/o/<op>/actions?a=<id>` | kolejka bramki: oczekujące na górze, pełne parametry, wynik, zatwierdź / odrzuć |
| Detekcje | `#/o/<op>/detections?c=<ref>` | kandydaci: etap, walidacja (lista sprawdzeń), backtest, emulacja, artefakty z treścią |
| Pokrycie | `#/o/<op>/coverage?layer=&t=<T…>` | macierz ATT&CK (taktyki × techniki) w czterech warstwach: telemetria, reguły, hunty, luki |
| Środowisko | `#/o/<op>/environment` | źródła, zdalne klastry, sondy z atrybutami widoczności, źródła danych, pokrycie hostów z listą brakujących |
| Wiedza | `#/o/<op>/knowledge?tab=facts\|assets\|reviews&state=` | fakty (autor, data, ważność, odwołanie; stany aktywny / proponowany / wygasły / odwołany / odrzucony), zasoby, historia ocen ustaleń; dodaj / odwołaj fakt, zaakceptuj / odrzuć propozycję |
| Wywiad | `#/o/<op>/intel` | fokus zagrożeń, raporty CTI, IOC z cyklem życia i obserwacjami |
| Raporty | `#/o/<op>/reports?kind=&m=` | raporty misji, SITREP, raport końcowy, AAR — wyrenderowany Markdown, pobranie `.md` / `.docx` |
| Jakość | `#/o/<op>/quality` | wyniki golden huntów względem baseline'u, hunty cykliczne |

Każdy obiekt ma adres: misja, węzeł grafu (`n=`), wiersz ledgera (`row=`), akcja (`a=`),
kandydat (`c=`), technika (`t=`). Adres można wkleić koledze; filtr tabeli też jest w adresie.

## 4. System wizualny

**Typografia.** Fonty systemowe (bez plików fontów): interfejs `system-ui`, dane i
identyfikatory `ui-monospace`. Skala: 11 · 12 · **13 (bazowy)** · 15 · 18 · 24 px; interlinia
1,45. Identyfikatory, zapytania, sha256, adresy IP i liczby w tabelach — zawsze krojem
o stałej szerokości i cyframi tabelarycznymi.

**Odstępy i gęstość.** Siatka 4 px (4, 8, 12, 16, 24, 32). Wiersz tabeli 30 px, nagłówek 28 px,
pasek górny 44 px, szyna 200 px (56 px zwinięta). Promień 4 px (kontrolki) i 6 px (panele).
Żadnych cieni poza szufladą i paletą; hierarchię budują powierzchnie i obramowania.

**Kolory — tokeny** (`css/tokens.css`; żaden inny plik nie zawiera wartości koloru):

| Token | Ciemny (domyślny) | Jasny |
|---|---|---|
| `--bg` | `#05111f` | `#f3f5f8` |
| `--surface-1` / `-2` / `-3` | `#0a1a2c` / `#10243a` / `#17304b` | `#ffffff` / `#eef2f6` / `#e2e8ef` |
| `--border` / `--border-strong` | `#1f3a57` / `#55799f` | `#d0d8e2` / `#72839a` |
| `--text` / `--text-2` / `--text-3` | `#e6edf5` / `#a9b8c8` / `#8fa1b4` | `#0b1b2b` / `#3f5165` / `#586a7e` |
| `--accent` (marka) | `#42f175` | `#0e9f4c`; tekst `#0a6e35`, wypełnienie przycisku `#0b7a3b` |
| `--link` | `#7cc4ff` | `#0b5cad` |

**Kolory semantyczne.** Kolor odpowiada na pytanie „co wymaga uwagi", nie „co się udało".
Każdy stan ma kolor **i** ikonę **i** etykietę tekstową.

| Znaczenie | Wartości | Ciemny | Jasny | Ikona |
|---|---|---|---|---|
| Werdykt | potwierdzona | `#ff7a7a` | `#ad1f26` | romb |
| | odrzucona | `#5ad19a` | `#156c3d` | okrąg |
| | nierozstrzygnięta | `#f5b942` | `#7a5000` | okrąg z połową |
| | w toku / otwarta | `#6fb3ff` / szary | `#1a55ab` / szary | okrąg z kropkami |
| Waga ustalenia | krytyczna · wysoka · średnia · niska · info | `#ff6482` · `#ff8a4c` · `#f5b942` · `#6fb3ff` · `#8fa1b4` | `#b3123a` · `#a03d06` · `#7a5000` · `#1a55ab` · `#586a7e` | słupki 4…0 |
| Luka (każdy rodzaj) | sonda · hosty · źródło danych · pole · retencja · inne | `#b794f6` | `#6b3fc4` | ikona rodzaju luki |
| Status zapytania | ok | zielony | zielony | ptaszek |
| | odrzucone (zakres, polityka, walidacja, budżet) | bursztyn | bursztyn | znak zakazu |
| | błąd | czerwony | czerwony | krzyżyk |
| | niepełne klastry | fiolet | fiolet | przekreślone oko |
| Akcja | oczekuje · zatwierdzona · wykonana · odrzucona · błąd | bursztyn · niebieski · zielony · szary · czerwony | jw. | zegar · ptaszek · dwa ptaszki · zakaz · krzyżyk |

Fiolet jest zarezerwowany dla **braku widoczności** (luki, niepełne klastry, atrybut sondy
`unknown`) — w całym UI oznacza to samo: „tego nie widzieliśmy", nie „tego nie było".
Hipoteza `nierozstrzygnięta` z luką pokazuje obok werdyktu fioletowy znacznik luki; nigdy nie
wygląda jak „odrzucona".

**Klauzula.** Domyślnie UI nie pokazuje klauzul: ani paska na górze, ani znaczników na
operacjach, misjach, ustaleniach, faktach i raportach, ani kolumn klauzuli w tabelach (dane i
klucze i18n zostają). Włącza je `ui.classification_marks: true` (pole `classification_marks`
w `GET /api/session`); decyduje o tym jedno miejsce, `ui.js` (`setClassificationMarks`,
`classification()`, `classificationMarks()`). Po włączeniu pasek na samej górze pokazuje
najwyższą klauzulę obiektów na ekranie, a każdy panel szczegółów i każda karta operacji ma własny
znacznik. Poziomy pochodzą z konfiguracji (`classification.levels`), kolor rośnie z indeksem
poziomu. Wyłączony pasek nie zostawia pustego miejsca (`hidden`, wiersz siatki ma wysokość 0).

## 5. Zasady interakcji

**Klawiatura** (pełna lista pod `?`):

| Skrót | Działanie |
|---|---|
| `Ctrl/⌘+K` | paleta poleceń: operacje, ekrany, misje, akcje, przełączniki |
| `g` potem `d m l a t c e k i r q` | pulpit, misje, ledger, akcje, detekcje, pokrycie, środowisko, wiedza, wywiad, raporty, jakość |
| `g o` | lista operacji |
| `g s` | źródła |
| `j` / `k`, `↓` / `↑` | następny / poprzedni wiersz lub węzeł |
| `Enter` | otwórz zaznaczony (szuflada albo ekran) |
| `Esc` | zamknij szufladę / okno / paletę |
| `/` | fokus na filtrze ekranu |
| `[` / `]` | poprzednia / następna zakładka |
| `1`…`6` | zakładka misji |
| `t` / `L` | motyw / język |
| `?` | pomoc |

Skróty jednoliterowe nie działają w polach tekstowych. Akcje zapisujące nigdy nie mają skrótu
jednoklawiszowego: zatwierdzenie otwiera okno potwierdzenia z fokusem na „Anuluj".

**Szuflada.** Szczegóły wiersza otwierają się po prawej bez opuszczania listy; `j`/`k` zmienia
wiersz przy otwartej szufladzie. Stan szuflady jest w adresie.

**Stany.** Ładowanie: szkielet w kształcie docelowej treści (bez spinnera na całą stronę).
Pusto: zdanie, dlaczego jest pusto, i polecenie CLI albo przycisk, który to zmienia. Błąd:
komunikat API, kod, przycisk „Ponów"; błąd jednego panelu nie zabiera reszty ekranu. API
niedostępne: baner na górze z automatycznym ponawianiem, ostatnie dane zostają na ekranie
oznaczone jako nieaktualne.

**Na żywo.** Misja w stanie `open`/`running` trzyma strumień SSE (`/events`); zdarzenie
odświeża dane misji (jedno odświeżenie na serię) i dopisuje się do osi zdarzeń. Pulpit
operacji odpytuje `/events` co 5 s, gdy karta jest widoczna. Wskaźnik „na żywo" w pasku
górnym; aktualizacje nie przesuwają przewinięcia ani fokusu i są ogłaszane w `aria-live`.

**Zapisy.** Tylko istniejące endpointy z RBAC: źródło (dodanie, zmiana, wyłączenie; admin),
nowa operacja i zmiana zakresu (lead), nowa misja, notatka/wskazówka, trop, fakt,
ocena ustalenia, decyzja o propozycji faktu, decyzja o akcji, wiadomość czatu, zadania
(sweep IOC, baseline, detekcja) i żądanie publikacji detekcji (sekcja 5b). Przycisk, do którego rola nie wystarcza, jest widoczny, ale
nieaktywny, z wyjaśnieniem wymaganej roli.

**Logowanie (tryb `api.auth: token`).** Gdy API odpowie 401, UI otwiera okno „Logowanie” z dwiema
kartami: „Konto” (nazwa użytkownika i hasło → `POST /api/login`; konto lokalne albo z katalogu,
bez zgadywania które) i „Token API” (token z `ogar user add`, dla osób, które go mają).
Komunikaty: tekst serwera przy 401, osobne przy 429 (konto czasowo zablokowane) i 503 (katalog
niedostępny, konta lokalne działają). Pole hasła jest czyszczone po każdej próbie; pola mają
`autocomplete` `username` / `current-password`, więc działają menedżery haseł. Zwrócony token
sesji trzymany jest w `sessionStorage` (ten sam klucz co token API) i nigdy nie jest
wyświetlany. W pasku górnym widać, kto jest zalogowany, i przycisk „Wyloguj” (`POST /api/logout`,
zapomnienie tokenu, powrót do okna logowania; to samo w palecie poleceń). Wygaśnięcie sesji w
trakcie pracy kończy się tym samym oknem, bez zmiany adresu (hash), a po ponownym zalogowaniu UI
odświeża tożsamość i rolę. Przy `api.auth: none` nie ma logowania ani przycisku „Wyloguj”.

**Bezpieczeństwo treści.** Tekst od agentów i z danych jest wstawiany wyłącznie jako tekst.
Linki zewnętrzne (Kibana, Arkime) otwierają się w nowej karcie z `rel="noopener noreferrer"`;
adres z danymi logowania nigdy nie jest pokazywany (odcina go API).

### 5a. Ocena ustaleń i propozycje faktów (ADR-016)

- **Ocena** (`js/review.js`) to etykieta, nie wyciszenie: ustalenie zostaje na każdej liście i w
  raporcie. Plakietka (potwierdzone / fałszywy alarm / oczekiwane; kto, kiedy i dlaczego w
  podpowiedzi) jest przy ustaleniu w misji (karta i panel), na pulpicie w „Najważniejszych
  ustaleniach” i w tabeli ocen. Ustalenie bez oceny nie ma nic.
- **„Oceń”** (rola `analyst`) jest w stopce panelu ustalenia i otwiera okno: ocena (trzy
  wybory), uzasadnienie (wymagane) i — tylko dla fałszywego alarmu i „oczekiwane” — propozycje
  faktów z `fact-drafts`, domyślnie niezaznaczone. Zaznaczone zapisują się jako **propozycje**.
  Ponowna ocena dopisuje nowy wiersz; obowiązuje ostatnia.
- **Propozycje** są w Wiedzy w filtrze „proponowany”: wiersze wyróżnione (bursztynowe tło i
  pasek), jedna linia na górze mówi, że to jeszcze nie kontekst. Kto zaproponował i źródło
  (`finding:…`) są w wierszu; „Akceptuj” prosi o potwierdzenie, „Odrzuć” o powód.
  Liczba propozycji czekających na decyzję jest przy pozycji „Wiedza” w szynie (widoczna z
  każdego ekranu); pulpit niczego nie dubluje.
- **Oceny** (zakładka w Wiedzy) to tabela historii ocen środowiska: kiedy, kto, ocena,
  ustalenie (link do misji), uzasadnienie.
- Podmioty faktów `process` i `domain` mają w formularzu jednolinijkową podpowiedź o
  dopasowaniu (po nazwie bez ścieżki; domena i poddomeny po granicy etykiety).

### 5b. Zadania analityka i publikacja detekcji

Zadania (`js/jobs.js`) to ta sama praca co w CLI, uruchamiana w tle przez `POST
/api/operations/{op}/jobs`; wszystko dalej przechodzi przez guard SIEM. Rejestr zadań jest w
pamięci serwera, więc UI niczego nie zapisuje w przeglądarce, a po restarcie serwera lista jest
pusta (ślad zostaje w audycie, skutki w ledgerze i grafie).

- **Chip „Zadania”** w pasku górnym (na każdym ekranie operacji) pokazuje liczbę zadań w toku;
  klik otwiera okno z ostatnimi zadaniami (status, rodzaj, kto, kiedy, czas trwania). Zadanie
  rozwija się do czytelnego wyniku: sweep — tabela trafień (typ, wartość, liczba, gdzie, link do
  ledgera) i uwagi; baseline — sekcje per źródło z liczbą kluczy i najczęstszymi wartościami oraz
  powodami pominięcia (fioletowa „pominięta”); detekcja — nazwa, rodzaj, źródło, linie walidacji,
  liczby backtestu i link do ekranu Detekcje; błąd — tekst błędu. Lista odświeża się z
  `/events` (zdarzenia `job.started` / `job.finished`, co 6 s) i, tylko gdy zadanie trwa,
  z `GET /jobs` co 3 s; zakończenie zadania daje toast i odświeża ekran.
- **Punkty wejścia** (rola `analyst`, dla obserwatora nieaktywne z wyjaśnieniem): „Uruchom sweep
  IOC” w Wywiadzie; „Oblicz baseline” na Pulpicie (etykieta, domyślnie `reference`, opcjonalne
  okno od–do, domyślnie okno operacji); „Utwórz detekcję” w stopce panelu ustalenia w misji
  (rodzaj reguły: automatycznie / Elastic / Suricata, wskazówka do 2000 znaków, źródło).
  Wybór źródeł jest widoczny tylko, gdy środowisko operacji ma więcej niż jedno źródło; dla
  detekcji domyślnie „z dowodów ustalenia” (pole `source` nie jest wysyłane).
- Odmowy serwera (409 — już działają dwa zadania, 422, 403) są czytelnie w oknie i w toaście.
- **Publikacja detekcji.** „Publikuj…” przy kandydacie (kolumna tabeli, zawsze widoczna z prawej
  krawędzi, i stopka szuflady) najpierw pyta `GET /detections/publish-options`. Jeśli zakresowi
  operacji brakuje akcji (`missing_actions`), okno wymienia je i prowadzi na pulpit („Zmień
  zakres”) zamiast formularza, który by się nie udał. Inaczej mówi wprost, że powstają tylko
  żądania czekające na zatwierdzenie na ekranie Akcje; „Przestrzeń Kibany” to lista z allowlisty
  serwera (plus „brak”), wyłączona z wyjaśnieniem, gdy zakres nie dopuszcza `kibana.rule_create`
  albo instancja nie ma zapisu do Kibany. Po sukcesie okno zamienia się w listę utworzonych żądań
  z linkami do Akcji; błąd z kodem jest tłumaczony, inny pokazuje `detail` z serwera.
- **Ustalenia do oceny** (zakładka na ekranie Misje, `js/findings.js`): ustalenia wszystkich misji
  operacji, domyślnie „nieocenione”, chipy: nieocenione / potwierdzone / fałszywy alarm /
  oczekiwane / wszystkie (z licznikami). Wiersz: waga, tytuł, misja, kiedy, ocena. Klik otwiera
  ustalenie w misji (`?n=`), gdzie działa panel i okno oceny z `review.js`; kolejka niczego nie
  ocenia sama. Limit API (1000) jest sygnalizowany notatką.

### 5c. Źródła i operacje klikane w UI (ADR-020)

Konfiguracja jako plik (YAML, CLI) zostaje granicą i punktem wyjścia, ale nie jest jedyną drogą:
źródła i operacje można zdefiniować w UI. Źródła należą do instancji, więc ekran **Źródła**
(`#/sources`, `js/views/sources.js`) jest osiągalny bez wybranej operacji: przycisk „Źródła” na
liście operacji i w pasku górnym, pozycja w palecie poleceń, skrót `g s`. Nie ma pozycji w szynie
operacji.

- **Lista.** Źródła pogrupowane wg środowiska; na źródło: nazwa, rodzaj, znacznik „główne”,
  pochodzenie, włączone / wyłączone, adres, weryfikacja TLS (wyłączona jest bursztynowa), czy jest
  zapisany klucz i certyfikat CA, tryb zapytań do klastrów zdalnych, Kibana, Arkime, wersja i kto
  zmienił ostatnio. **Klucza nigdy się nie pokazuje ani nie pobiera** — API mówi tylko, czy jest.
- **Źródła z pliku konfiguracyjnego** są tylko do odczytu (bez „Edytuj” i „Wyłącz”, z podpowiedzią,
  że zmienia się je w pliku); „Sprawdź połączenie” działa także na nich.
- **Dodaj / Edytuj** (rola `admin`): okno z adresem, środowiskiem, rodzajem, znacznikiem źródła
  głównego, kluczem, CA (PEM), Kibaną, trybem zapytań zdalnych i Arkime. Przy edycji pole klucza
  (i hasła Arkime) jest puste z podpowiedzią „zostaw puste, żeby zachować zapisany klucz”; wpisanie
  wartości to rotacja. Zapis nie wymaga udanego testu, ale gdy ostatni test **tych samych wartości**
  się nie powiódł, pierwszy klik „Zapisz” pokazuje błąd i zmienia przycisk na „Zapisz mimo błędu”
  (zmiana dowolnego pola cofa to zapytanie). Po zapisie uwagi serwera (np. wyłączona weryfikacja
  certyfikatu) pokazuje osobne okno.
- **Wyłącz / Włącz** wysyła `PUT` z samym `enabled`; wyłączenie prosi o potwierdzenie.
- **Sprawdź połączenie** (`js/probe.js`) — w oknie przed zapisem (`POST /api/sources/probe`, w
  edycji z `name`, żeby użyć zapisanego klucza) i na istniejącym źródle (`GET
  /api/sources/{name}/probe`, rola `lead`). Wynik: osiągalne albo tekst błędu; backend i języki
  zapytań; zdalne klastry ze stanem połączenia; liczba zbiorów danych i dziesięć największych z
  liczbą dokumentów z 30 dni; proponowane wzorce; uwagi jako ostrzeżenia. Test trwa kilka sekund,
  więc ma wskaźnik pracy.
- **Kreator „Nowa operacja”** (rola `lead`, `js/wizard.js`, lista operacji): (1) nazwa, zespół,
  środowisko (wybór tylko gdy jest więcej niż jedno); (2) dane — dla każdego źródła środowiska
  `GET /api/sources/{name}/probe` z osobnym wskaźnikiem, zbiory danych z liczbami jako kontekst,
  **wzorce do zaznaczenia** oraz pole „zaawansowane” na wzorce wpisane ręcznie (przecinki lub nowe
  linie); źródło główne jest wymagane i nie da się go pominąć, źródło, które nie odpowiada,
  pokazuje błąd, „Ponów” i (poza głównym) „Pomiń to źródło”; (3) czas — „ostatnie N dni” (okno
  ruchome, domyślnie 7) albo stałe od–do; (4) dozwolone akcje zapisujące z `action_kinds`, wszystkie
  odznaczone, z jednym zdaniem, że każda akcja i tak wymaga zatwierdzenia; (5) podsumowanie i
  „Utwórz operację”, po czym UI przechodzi do nowej operacji. Błędy serwera (409, 422) są w oknie.
- **„Szybka operacja”** — jedno kliknięcie: `hunt-<rrrrmmdd-ggmm>` na pierwszym środowisku, wszystkie
  wzorce zaproponowane przez sondy źródeł, ostatnie 7 dni, bez akcji zapisujących. To samo
  `GET …/probe` i `POST /api/operations` co kreator; okno pokazuje postęp każdego kroku i błędy
  (źródło poboczne, które nie odpowiada, jest pominięte z ostrzeżeniem; główne bez wzorców
  kończy się komunikatem, że trzeba użyć kreatora).
- **Zakres operacji** (Pulpit, panel „Zakres operacji”): środowisko, okno („ostatnie N dni (okno
  ruchome)” z bieżącymi datami albo dwie daty), dozwolone akcje, limity i wzorce per źródło.
  „Zmień zakres” (rola `lead`) otwiera te same wybieraki wypełnione obecnym zakresem; „Pokaż
  zmiany” pokazuje, co dodaje, co usuwa (wzorce, akcje, okno), prosi o powód (co najmniej 3 znaki)
  i dopiero „Zapisz zakres” wysyła `PUT …/scope`; bez zmian zapis jest nieaktywny. Pod spodem
  panel „Historia zakresu” (`GET …/scope-history`): kto, kiedy, powód, dodane i usunięte.
  Okno w historii podaje serwer po angielsku („last 7 days”).

### 5d. Alerty: kolejka triage (ADR-022)

Ekran **Alerty** (`js/views/alerts.js`, wspólne elementy w `js/alerts.js`) pokazuje grupy alertów
(jedna sygnatura na jednym hoście lub adresie) ze stałej kolejki. Stoi zaraz po Misjach w szynie;
przy pozycji jest licznik grup w stanie „nowa” spośród rodzajów, które kolejka ocenia sama
(reguły SIEM i sensory), odświeżany razem z resztą szyny (przy zmianie operacji i po każdym
zakończonym zadaniu). Nad tabelą stała uwaga: OGAR tylko czyta alerty, werdykt nic nie zmienia w
SIEM-ie, kolejka ma budżet na przebieg i na dobę.

- **Przyciski** (rola `analyst`): „Odśwież z SIEM” (`alert_sync`, tylko odczyt) i „Oceń kolejne”
  (`alert_triage` bez limitu; budżet stosuje serwer). Oba idą przez `startJob`, więc postęp i
  wynik są w panelu „Zadania”, a po zakończeniu lista się przeładowuje (to samo odświeżenie, co
  po innych zadaniach). Ocena prosi o potwierdzenie, bo uruchamia misje z modelem (około dwóch
  minut każda) i zużywa budżet dzienny; odświeżenie nie pyta.
- **Filtry** (w adresie): stan (wszystkie / nowa / w trakcie / oceniona / błąd), werdykt
  (prawdziwy / wyjaśniony / fałszywy / do sprawdzenia), rodzaj grupy i tekst po sygnaturze, hoście i refie.
  Domyślnie widać reguły SIEM i sensory; **reguły z logów** (nazwa reguły w zwykłych logach,
  np. znaczniki Sysmon, ich bywa dużo) są za osobnym chipem z licznikiem i z uwagą, że kolejka
  zostawia je człowiekowi. Liczniki chipów uwzględniają pozostałe filtry.
- **Tabela:** waga (także „nieznana”), sygnatura, host/adres, liczba, ostatnio (względnie, pełna
  data w podpowiedzi), techniki, stan, werdykt (prawdziwy — czerwony, fałszywy — zielony, do
  sprawdzenia — bursztynowy; uzasadnienie w podpowiedzi), link do misji. Sortowanie jak w
  innych tabelach. API zwraca do 1000 grup; przy limicie jest notatka.
- **Szuflada** (`?g=<ref>`): wszystko z wiersza, uzasadnienie werdyktu jako zwykły tekst,
  pierwszy i ostatni alert, czas oceny, zapytanie synchronizacji (link do ledgera), tekst błędu
  dla stanu „błąd”, „Oceń tę grupę” (analyst; `alert_triage` z `group`) i „Otwórz misję”.
- **Stan pusty** wyjaśnia, że grupy pojawią się po „Odśwież z SIEM”, o ile w zakresie operacji
  jest indeks alertów albo dane z sondy.
- **Panel zadań:** odświeżenie — liczby (grupy, nowe, zaktualizowane, wróciły do kolejki,
  zapytania) i ewentualne błędy odczytu; ocena — budżet „dzień: użyte / maks.”, ewentualne
  odświeżenie, tabela ocenionych grup (werdykt, link do misji, błędy), pominięte pogrupowane wg
  powodu (budżet dzienny, budżet przebiegu, waga poniżej progu, grupa z logów); `busy` — wiersz
  „inny przebieg kolejki trwa”.
- **Pulpit:** jednolinijkowa notatka „Alerty: N nowych, M prawdziwych do przejrzenia” z linkiem
  na ekran; znika, gdy operacja nie ma grup alertów.
- **Sprawdzono** w przeglądarce na operacji `pilot-goad` (GOAD, tylko odczyt): lista, filtry i
  liczniki, szuflada oceny zakończonej, przejście do misji i do ledgera, filtr tekstowy, skrót
  `g w`, motyw jasny i język angielski, odświeżenie z SIEM (w chwili próby kolejkę trzymał inny
  przebieg, więc wynik to ścieżka `busy`). Wyniki udanego odświeżenia i oceny — z podstawionych
  obiektów zadań. Przycisków oceny nie uruchamiano (misje z modelem, budżet dzienny).
- **Uwaga do API:** `ledger_id` grupy to tylko pierwsze 8 znaków identyfikatora, a
  `GET /api/ledger/{id}` wymaga pełnego UUID; ekran Ledger znajduje wiersz po prefiksie wśród
  1000 najnowszych, więc bardzo stare zapytanie synchronizacji może się nie znaleźć.

### 5e. Werdykt na dwóch osiach i fakty, które wyjaśniają (ADR-023)

Werdykt hipotezy nadal znaczy „aktywność wystąpiła”. Obok niego UI pokazuje **ocenę**, liczoną
przez kod (nie model) z ocen analityków i zatwierdzonych faktów; API daje ją przy odczycie
(`assessment`, `explained_by`), UI niczego sam nie liczy.

- **Misja:** przy potwierdzonej hipotezie drugi znacznik: „złośliwa” (czerwony, romb),
  „wyjaśniona” (niebieski, ptaszek), „nieoceniona” (szary, pół). Podpowiedź: werdykt mówi, że
  aktywność wystąpiła; ocenę liczy kod z ocen i faktów. Dla „wyjaśnionej” karta i szuflada
  hipotezy wymieniają fakty wyjaśniające jako linki do ekranu Wiedza (`?fact=<ref>`).
  Znacznik „znany kontekst” zostaje (to inna informacja: fakt dotyka obiektu). Ustalenie z
  niepustym `explained_by` ma w karcie znacznik „wyjaśnione faktem <ref>”, a w szufladzie notkę
  z linkami do faktów. Hipoteza nie-potwierdzona nie ma znacznika oceny (serwer wysyła `null`).
- **Alerty:** czwarty werdykt grupy „wyjaśniony” (niebieski, ptaszek: aktywność prawdziwa, ale
  oczekiwana) w tabeli, szufladzie (z notką, że w SIEM nic się nie zamyka), chipach filtra z
  licznikami (`?v=explained`) i w zadaniu `alert_triage`. „Prawdziwy” nadal znaczy „do
  przejrzenia”; pulpit dopisuje „Wyjaśnionych: K” do notki o alertach. Licznik w szynie bez zmian
  (liczy grupy „nowa”).
- **Panel zadań:** wynik `alert_triage` z niepustym `proposed_facts` pokazuje notkę
  „Zaproponowano fakty: N” z linkiem do propozycji w Wiedzy (`knowledge?state=proposed`).
- **Wiedza:** kolumna „Wyjaśnia” w tabelach faktów i propozycji (chipy technik przedrostkiem
  „wyjaśnia”; pusta lista to szary napis „tylko kontekst”), ten sam wiersz w szufladzie z notką,
  co fakt zmienia. Formularz „Dodaj fakt” ma opcjonalne pole „Wyjaśnia techniki” (identyfikatory
  po przecinku, wysyłane jako lista; błąd 422 serwera, np. nieznana technika, pokazuje się w
  dialogu). Propozycja z technikami ma w szufladzie, w oknie akceptacji i nad tabelą propozycji
  wyraźne ostrzeżenie: akceptacja znaczy, że ustalenia tylko z tymi technikami na tym obiekcie
  dostaną ocenę „wyjaśnione”, a kolejka alertów przestanie je pokazywać jako prawdziwe; do tego
  przypomnienie, że powtarzalność nie jest dowodem niewinności.
- **Pulpit:** pod „Hipotezy wg werdyktu” cienki pasek „Potwierdzone hipotezy wg oceny”
  (złośliwa / wyjaśniona / nieoceniona), gdy `summary.assessments` ma jakąkolwiek wartość.
- **Sprawdzono** w przeglądarce na serwerze z danymi z testów (pamięć, bez LLM): karta i szuflada
  hipotezy z oceną „wyjaśniona” i linkiem do faktu, znacznik i notka przy ustaleniu, tabela faktów
  z kolumną „Wyjaśnia”, propozycja i okno akceptacji z ostrzeżeniem, formularz z nieznaną
  techniką (komunikat 422 w dialogu), pasek ocen na pulpicie. Ekran Alerty — z podstawioną
  odpowiedzią `fetch` (brak grup alertów w tych danych): szuflada „wyjaśnionego”, chipy filtra.
  Tylko statycznie: panel zadań z `proposed_facts`, motyw jasny, język polski w tych widokach
  (parytet kluczy sprawdza test).

### 5f. Poprawki po przebiegu end-to-end

- **Czas.** Wszystkie znaczniki czasu są domyślnie w UTC z przyrostkiem „UTC”; przycisk w pasku
  górnym (obok języka i motywu) przełącza na czas lokalny przeglądarki z pokazanym przesunięciem
  (np. „+01:00”). Wybór jest w `localStorage` (`ogar-tz`); jedyne miejsce formatowania to `fmt`
  w `i18n.js`. Pola daty (zakres operacji, okno misji) mówią, w jakiej strefie je czytają, i
  zamieniają wartość na ISO przez tę samą strefę; przełączenie strefy zamyka otwarte okna.
- **Okna.** Zmiana adresu zamyka każde otwarte okno; Esc zamyka je niezależnie od fokusu; klik w
  tło okna, w którym coś wpisano lub zaznaczono (kreator operacji), jest ignorowany.
- **Dostępność.** Pola wyboru i przełączniki mają etykiety powiązane przez `id`/`for`
  (`ui.check`), a nazwa dostępności jest tekstem, który widać, nie osobnym skrótem. Karty
  hipotez, intencji i ustaleń oraz węzły grafu są przyciskami, których nazwa jest ich treścią.
- **Akcje.** Szuflada pokazuje nad surowymi parametrami podgląd z serwera (`preview`): reguła
  Kibany (zapytanie, indeksy, próg, waga, techniki, harmonogram; stan „wyłączona” wyraźnie), zmiana
  w repozytorium (pliki z rozmiarem i sha256, TOML reguły), emulacja (polecenie, sprzątanie,
  wymagania wstępne z ostrzeżeniem, że OGAR ich nie uruchamia). Wykonaną emulację powiązaną z
  kandydatem można sprawdzić przyciskiem „Sprawdź detekcję”. Każdy rodzaj akcji ma przetłumaczony
  tytuł nad angielskim opisem generowanym przez system.
- **Detekcje.** Klik w wiersz otwiera szufladę z `GET /detections/{kandydat}`: etap (zmieniany
  przez analityka), reguła TOML i reguła Kibany, instrukcja triage, uwagi z walidacji. „Zgłoś
  emulację” wybiera test (technika kandydata, filtr tekstowy), host z allowlisty i argumenty;
  powstaje oczekująca akcja.
- **Misje.** Okno czasu nowej misji: całe okno operacji / ostatnie N godzin / od–do; zawężone okno
  widać w nagłówku misji. Ustalenia z uruchomieniami emulacji OGAR w oknie mają znacznik
  (kontekst, nie werdykt). Czat zakończonej misji może zaproponować kartę „Uruchom misję
  kontynuującą”. Okno oceny nie ma domyślnego werdyktu; zapis wymaga werdyktu i uzasadnienia.
  Misja przerwana restartem (`failed` z opisem „Interrupted…”) ma własną etykietę „przerwana”.
- **Alerty.** Domyślna kolejność to kolejność serwera (nowe/błędne, waga, świeżość); chip „werdykt z
  operacji X” i znacznik „powiązane: N” (lista w szufladzie).
- **Środowisko i wywiad.** Przyciski zamiast poleceń CLI: discovery (zadanie `discovery`),
  synchronizacja inwentarza z katalogu i import pliku (rola lead; inwentarz odziedziczony jest
  opisany), edytor fokusu zagrożeń (aktorzy z `/api/attack/actors`, techniki, raporty). Wskaźnik
  bez `last_swept_at` ma „nie sprawdzano w tym środowisku” zamiast „0”.
- **Kreator.** Alerty SIEM są osobną, domyślnie niezaznaczoną grupą wzorców; ostrzeżenia sondy są
  tłumaczone po kodzie; lista zbiorów danych rozwija się („+N więcej”); każda akcja ma opis, a
  notatka mówi, że publikacja detekcji wymaga `repo.commit` (i `kibana.rule_create`).

### 5g. Podpowiedzi w interfejsie: „co dalej", pomoc ekranu, przewodnik

Nowy analityk nie wie, w jakiej kolejności pracować. Wskazówki są częścią interfejsu, trzy
warstwy, wszystkie po polsku i angielsku, każdą da się zamknąć i żadna nie blokuje pracy.

1. **„Od czego zacząć” (pulpit operacji, `js/next.js`).** Lista dziesięciu kroków w kolejności
   pracy: operacja i zakres, discovery, inwentarz hostów (opcjonalny), alerty, misja, ocena
   ustaleń, detekcja, zatwierdzenie, emulacja (opcjonalna, tylko lab), raport. Każdy wiersz ma
   stan (zrobione / następny / później / opcjonalny: tekst i ikona, nie sam kolor), jedno zdanie
   (do 140 znaków) i jeden przycisk, który otwiera miejsce pracy albo istniejące okno („Uruchom
   discovery”, „Nowa misja”, „Oceń ustalenia (czeka: N)”). Wyróżniony jest dokładnie jeden
   wiersz: pierwszy wymagany, niezrobiony. Stan liczy kod z danych, które pulpit i tak ładuje
   (`/summary`, `/environment`, `/inventory`, `/alerts/counts`, `/findings`, `/actions`); krok,
   którego stanu API nie podaje (raport), nie dostaje „ptaszka”. Panel zwija się do jednej
   linii „Dalej: …” (wybór pamiętany per operacja w `localStorage`, bez dostępu do niego też
   działa); gdy nie ma kroku wymaganego, zostaje krótka linia „wszystko gotowe”. Lista operacji
   bez żadnej operacji pokazuje opis w trzech zdaniach i wybór „Szybka operacja” / „Nowa
   operacja”.
2. **Pomoc ekranu (`js/help.js`).** Przycisk „?” w nagłówku każdego ekranu, przycisk pomocy w
   pasku górnym, klawisz `?` i polecenie „Pomoc: ten ekran” w palecie otwierają ten sam panel
   boczny: do czego służy ekran, typowe kliknięcia i pojęcia, które mylą (werdykt, ocena, luka,
   dowód…). Na ekranie misji także jedna linia o każdej karcie (Hunt, Graf, Ledger, Ślad
   agentów, Raport, Czat; to samo jest podpowiedzią karty). Skróty klawiszowe są drugą sekcją.
   Treść to klucze `hlp.<ekran>.*` w słownikach; test sprawdza, że każdy ekran szyny ma komplet
   w obu językach.
3. **Przewodnik (`js/tour.js`).** Osiem kroków (przełącznik operacji, Pulpit, Środowisko, Alerty,
   Misje, Detekcje, Akcje, pomoc) w małym dymku obok objaśnianego elementu, bez przyciemnienia
   i bez blokowania kliknięć. Pokazuje się raz na przeglądarkę (flaga `ogar-tour-seen`), gdy
   pierwszy raz otwarta jest operacja; „Pomiń” i zakończenie ustawiają flagę. Restart: panel
   pomocy i paleta („Pokaż przewodnik”). Sterowanie z klawiatury: strzałki, Esc = pomiń, fokus
   trafia do dymku i wraca tam, skąd przyszedł. Brak elementu na stronie (nie ma operacji, wąski
   ekran) daje dymek na środku; zmiana rozmiaru i przejście do innego ekranu ustawiają go na
   nowo; otwarte okno chowa dymek na czas swojego trwania.

Bez zmian w API ani w kontrakcie danych; wszystko poza `src/ogar/web/` to ten opis i test.

### 5h. Lista operacji: tabela, archiwum, usuwanie

Przy dwudziestu operacjach (większość to skończone testy) siatka kart nie pozwala niczego
odłożyć ani porównać. Zmiany:

- **Tabela jako domyślny widok** (`js/views/operations.js`): nazwa (link), środowisko, faza,
  okno czasu, misje (ze znacznikiem „aktywne”), ustalenia, luki, czeka na decyzję, ostatnia
  aktywność, menu „⋯”. Domyślnie sortowanie po ostatniej aktywności, najnowsze u góry; nagłówki
  sortują. Liczby przychodzą jednym wywołaniem `GET /api/operations/overview`. Karty zostają
  jako przełącznik Tabela / Karty (wybór w `localStorage`). Nad tabelą: filtr tekstowy,
  Aktywne (domyślnie) / Zarchiwizowane / Wszystkie i filtr środowiska (gdy jest więcej niż jedno).
  Operacja ze środowiska, którego ta instancja nie obsługuje, ma szary znacznik „poza tą instancją”.
- **Archiwum jest zwykłym sposobem odłożenia operacji** (`js/archive.js`): odwracalne, nic nie
  ginie. „Archiwizuj…” pyta o powód (wymagany) i przy `operation_busy` pokazuje, co blokuje
  (misje w toku, zadania, wnioski czekające na decyzję). Zarchiwizowana operacja jest tylko do
  odczytu **w warstwie usług**, nie tylko w UI; interfejs pokazuje znacznik „zarchiwizowana”,
  pasek „Zarchiwizowana <data> przez <kto>: <powód> — tylko do odczytu” z przyciskiem
  „Przywróć z archiwum” (lead) i wyłącza przyciski zapisu jednym wspólnym miejscem
  (`ui.gated` + `ui.isReadOnly`) z wyjaśnieniem w podpowiedzi. Panel „Od czego zacząć” zostaje
  jedną linią. Przełącznik operacji w pasku górnym pokazuje aktywne (i bieżącą, jeśli jest w
  archiwum). Raporty i eksporty działają dalej.
- **Usuwanie jest celowo wąskie:** „Usuń…” pojawia się tylko przy operacji bez misji, wymaga
  wpisania nazwy (admin) i wyjaśnia regułę; gdy serwer odmówi (`operation_not_empty`), pokazuje
  liczby i proponuje archiwizację.
- Menu „⋯” jest też w nagłówku pulpitu operacji. Na telefonie kolumny opcjonalne znikają.

## 6. Dostępność

- Kontrast WCAG 2.1 AA w obu motywach: tekst ≥ 4,5:1, elementy graficzne i obramowania
  kontrolek ≥ 3:1 (wartości tokenów dobrane do tych progów).
- Pełna obsługa z klawiatury, kolejność fokusu zgodna z układem, widoczny pierścień fokusu
  (2 px, kolor marki, odsunięty), „Przejdź do treści" jako pierwszy element.
- Żadna informacja wyłącznie kolorem: werdykt, waga, luka i status mają ikonę i tekst.
- Semantyka: tabele jako `<table>` z nagłówkami, zakładki `role="tablist"`, okna dialogowe z
  pułapką fokusu i powrotem fokusu, węzły grafu jako przyciski z `aria-label`.
- `prefers-reduced-motion` wyłącza animacje; `prefers-color-scheme` wybiera motyw przy
  pierwszym uruchomieniu (potem decyduje użytkownik).
- Okno 1280 px to pełny układ; poniżej 1100 px szyna zwija się do ikon, szuflada staje się
  nakładką; poniżej 820 px (tablet) tabele przewijają się w poziomie, a siatki pulpitu
  układają w jedną kolumnę.

## 7. Weryfikacja

### Zrzuty ekranu

Dane: lab (operacje `demo-e2e`, `lab-dco`, `eval-4`, `verify-ccs`), okno 1600 × 1000, PL.
Każdy ekran ma wersję ciemną i jasną: `docs/assets/ui/<ekran>-dark.png` i `-light.png`.

| Ekran | Ciemny | Jasny |
|---|---|---|
| Operacje | [operations-dark](assets/ui/operations-dark.png) | [operations-light](assets/ui/operations-light.png) |
| Pulpit operacji | [dashboard-dark](assets/ui/dashboard-dark.png) | [dashboard-light](assets/ui/dashboard-light.png) |
| Misje | [missions-dark](assets/ui/missions-dark.png) | [missions-light](assets/ui/missions-light.png) |
| Misja — Hunt | [mission-hunt-dark](assets/ui/mission-hunt-dark.png) | [mission-hunt-light](assets/ui/mission-hunt-light.png) |
| Misja — obserwacja, zapytanie, dowód, link do Kibany | [mission-evidence-dark](assets/ui/mission-evidence-dark.png) | [mission-evidence-light](assets/ui/mission-evidence-light.png) |
| Misja — Graf | [mission-graph-full-dark](assets/ui/mission-graph-full-dark.png) | [mission-graph-full-light](assets/ui/mission-graph-full-light.png) |
| Misja — Graf, zaznaczone ustalenie i jego ścieżka | [mission-graph-dark](assets/ui/mission-graph-dark.png) | [mission-graph-light](assets/ui/mission-graph-light.png) |
| Misja — Ledger (odrzucone z powodami) | [mission-ledger-dark](assets/ui/mission-ledger-dark.png) | [mission-ledger-light](assets/ui/mission-ledger-light.png) |
| Misja — Ślad agentów | [mission-trace-dark](assets/ui/mission-trace-dark.png) | [mission-trace-light](assets/ui/mission-trace-light.png) |
| Misja — Raport | [mission-report-dark](assets/ui/mission-report-dark.png) | [mission-report-light](assets/ui/mission-report-light.png) |
| Misja — Czat | [mission-chat-dark](assets/ui/mission-chat-dark.png) | [mission-chat-light](assets/ui/mission-chat-light.png) |
| Ledger (niepełne klastry) | [ledger-dark](assets/ui/ledger-dark.png) | [ledger-light](assets/ui/ledger-light.png) |
| Akcje (oczekująca, pełne parametry) | [actions-dark](assets/ui/actions-dark.png) | [actions-light](assets/ui/actions-light.png) |
| Detekcje | [detections-dark](assets/ui/detections-dark.png) | [detections-light](assets/ui/detections-light.png) |
| Pokrycie ATT&CK | [coverage-dark](assets/ui/coverage-dark.png) | [coverage-light](assets/ui/coverage-light.png) |
| Środowisko (zdalny klaster, sondy) | [environment-dark](assets/ui/environment-dark.png) | [environment-light](assets/ui/environment-light.png) |
| Środowisko (pokrycie hostów) | [environment-hosts-dark](assets/ui/environment-hosts-dark.png) | [environment-hosts-light](assets/ui/environment-hosts-light.png) |
| Wiedza | [knowledge-dark](assets/ui/knowledge-dark.png) | [knowledge-light](assets/ui/knowledge-light.png) |
| Wywiad | [intel-dark](assets/ui/intel-dark.png) | [intel-light](assets/ui/intel-light.png) |
| Raporty | [reports-dark](assets/ui/reports-dark.png) | [reports-light](assets/ui/reports-light.png) |
| Jakość | [quality-dark](assets/ui/quality-dark.png) | [quality-light](assets/ui/quality-light.png) |

Stany i układy: [pusta lista misji](assets/ui/empty-missions-dark.png),
[API niedostępne](assets/ui/api-offline-dark.jpg), [okno 1280 px z szufladą](assets/ui/narrow-1280-dark.png),
[tablet 820 px](assets/ui/tablet-820-dark.png), [pulpit po angielsku](assets/ui/dashboard-en-dark.png).

![Misja: od werdyktu do dowodu](assets/ui/mission-evidence-dark.png)

### Co sprawdzono (lab, tylko odczyt)

- **Każdy ekran w obu motywach** na danych labu; obchód 32 adresów (w tym nieistniejąca
  operacja, ekran i misja) bez błędu w konsoli i bez panelu błędu.
- **Żądania sieciowe:** wyłącznie do własnego hosta (lista zasobów przeglądarki: 0 obcych);
  `tests/unit/test_web_static.py` pilnuje, żeby w źródłach UI nie było żadnego obcego adresu.
- **Klawiatura, zadanie 1 i 2** (triage i droga do dowodu): `g m` → `j` → `Enter` (misja) →
  `j`… → `Enter` (szuflada obserwacji: zapytanie, okno czasu, podgląd dowodu, „Otwórz w
  Kibanie") → `j` (szuflada pokazuje kolejny węzeł) → `Esc` (fokus zostaje na węźle).
- **Klawiatura, zadanie 3** (akcja): `g a` → `j` → `Enter` (szuflada akcji oczekującej z pełnymi
  parametrami) → `→` (fokus do szuflady) → `Tab` do „Zatwierdź i wykonaj" → `Enter` otwiera
  potwierdzenie z fokusem na „Anuluj" → `Enter` anuluje. Żądanie decyzji nie zostało wysłane.
- **Paleta i filtry:** `Ctrl+K` → „wiedza" → `Enter`; `/` ustawia fokus na filtrze; okno
  „Dodaj fakt" otwiera się z fokusem w pierwszym polu i zamyka `Esc`.
- **Stany:** operacja bez misji (`verify-esql-probe`) na każdym ekranie pokazuje, dlaczego jest
  pusto i co to zmienia; po zatrzymaniu serwera pojawia się baner, filtry z cache'u zostają,
  panel danych ma „Ponów"; po starcie serwera ekran wraca sam.
- **Na żywo:** misja w stanie `open` (`eval-4`) — strumień SSE podłączony, wskaźnik „na żywo",
  zdarzenie na osi, jedno odświeżenie po serii zdarzeń (bez pętli żądań).
- **Wąskie okna:** 1280 px z otwartą szufladą (drzewo huntu w jednej kolumnie, kolumny
  drugorzędne tabel schowane) i 820 px (szyna zwinięta do ikon, szuflada jako nakładka).
- **Kontrast:** policzony dla tokenów w obu motywach: tekst i kolory semantyczne na każdej
  powierzchni oraz na własnym „miękkim" tle ≥ 4,5:1; obramowania kontrolek ≥ 3:1.

### Źródła, kreator i zakres (ADR-020)

Sprawdzone w przeglądarce na labie GOAD (serwer z kodem tego drzewa, tylko odczyt klastra):
„Sprawdź połączenie” na źródle z pliku (osiągalne, zbiory danych z liczbami, ostrzeżenie o
niewidocznych klastrach zdalnych jako uwaga); dodanie źródła zapisanego w UI (adres, klucz i CA
wstawione bez wyświetlania), test przed zapisem, edycja na adres nieosiągalny — test pokazuje
czytelny błąd, a „Zapisz” prosi o potwierdzenie — oraz wyłączenie; kreator (walidacja źródła
głównego, zaznaczenie wzorca, okno ruchome, podsumowanie, utworzenie); „Szybka operacja”; zmiana
zakresu (nowe wzorce, akcja, okno 7 → 14 dni, powód) z wpisem w historii; brak paska klauzuli i
znaczników na każdym ekranie operacji i na liście operacji, bez przesunięcia układu. Włączenie
`classification_marks` sprawdzono wywołaniem funkcji modułu (znacznik i pasek wracają), nie
konfiguracją serwera.

### Czego nie sprawdzono na labie

- **Zapisów z UI** — decyzji o akcji, dodania i odwołania faktu, notatki, tropu, nowej misji,
  czatu (reguła zlecenia: nic nie zapisywać w labie). Endpointy są pokryte testami API; kod UI
  tych ścieżek przeszedł tylko przegląd i próbę do okna potwierdzenia.
- **Generowania SITREP / raportu końcowego / AAR** z UI (woła model) — endpoint ma test na
  `ScriptedLLM`.
- **Misji faktycznie biegnącej** z napływem nowych węzłów — w labie nie było takiej misji;
  sprawdzony jest strumień i odświeżanie na misji `open` bez nowych zdarzeń.
- **Trybu `api.auth: token`** z katalogiem LDAP w przeglądarce; okno logowania sprawdzono na
  żywo z kontem lokalnym i tokenem API (bez ścieżek 429 i 503 w przeglądarce).
- **Czytnika ekranu** — semantyka i fokus są zaimplementowane, ale nie było przejścia z
  VoiceOver/NVDA.

## 8. Decyzje do potwierdzenia

Podjęte tak, by chronić zasady z `CLAUDE.md`; właściciel może je zmienić.

1. **Raporty operacji (SITREP, końcowy, AAR) powstają na żądanie** (`GET
   /api/operations/{id}/reports/{kind}`, rola `analyst`), bo składanie raportu woła model
   reportera i zostawia wiersz audytu. UI nie generuje ich samo przy wejściu na ekran — robi to
   przycisk. Alternatywa: zapisywać raporty w bazie i tylko je listować.
2. **Atrybuty sond i inwentarz hostów są w UI tylko do odczytu** (zmiana przez `ogar sensor
   set` / `ogar inventory import`); ekran pokazuje polecenie. Edycja w UI wymagałaby nowych
   endpointów zapisujących.
3. **Historia czatu HITL żyje w sesji przeglądarki** — backend jej nie przechowuje; skutki
   rozmowy (hipoteza, wskazówka, decyzja o tropie) są w grafie i audycie.
4. **„Potwierdzona" jest czerwona, „odrzucona" zielona** — kolor oznacza zagrożenie, nie sukces
   testu hipotezy.
5. **Kotwice hipotez (techniki, źródła danych) są etykietami w szczegółach węzła, nie węzłami
   grafu** — graf pokazuje wyłącznie tok rozumowania misji.
6. **Ekran Detekcje woła `GET /detections`, które liczy alerty zapytaniem przez guard** — każde
   otwarcie ekranu zostawia wiersz w ledgerze (zachowanie istniejącego endpointu).
7. **Wyniki ewaluacji czytane są z `var/evals/` względem katalogu roboczego serwera** — tak
   zapisuje je `ogar eval`.
