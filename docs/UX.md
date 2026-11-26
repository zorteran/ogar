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
┌ pasek klauzuli (najwyższa klauzula na ekranie) ────────────────────────────────────────┐
├ pasek górny: logo · operacja ▾ · okruszki · na żywo · Ctrl+K · PL/EN · motyw · rola ───┤
│ szyna        │ widok                                              │ szuflada szczegółów │
│ nawigacji    │ (nagłówek, filtry, tabela / drzewo / graf)         │ (wiersz, węzeł,     │
│              │                                                    │  dowód, akcja)      │
└──────────────┴────────────────────────────────────────────────────┴─────────────────────┘
```

Wszystko poniżej poziomu „Operacje" dzieje się w kontekście jednej operacji (zakres jako kod).

| Ekran | Adres | Co na nim jest |
|---|---|---|
| Operacje | `#/` | karty operacji: faza, klauzula, środowisko, okno czasu, wzorce per źródło |
| Pulpit operacji | `#/o/<op>` | faza i checklista, zakres per źródło, liczniki (hipotezy wg werdyktu, ustalenia wg wagi, luki wg rodzaju, ledger wg statusu), akcje oczekujące, sondy i klastry ze stanem, pokrycie hostów, ostatnie zdarzenia |
| Misje | `#/o/<op>/missions` | tabela misji z licznikami werdyktów, ustaleń i luk; nowa misja |
| Misja | `#/o/<op>/m/<id>?tab=…&n=<węzeł>` | zakładki: **Hunt** (drzewo hipoteza → intencja → obserwacja, ustalenia, luki, tropy), **Graf** (SVG), **Ledger**, **Ślad** agentów, **Raport**, **Czat**; szuflada węzła z dowodem |
| Ledger | `#/o/<op>/ledger?status=&source=&mission=&incomplete=&q=&row=` | każde zapytanie: status, źródło, niepełne klastry, powód odrzucenia, dowód, link do Kibany |
| Akcje | `#/o/<op>/actions?a=<id>` | kolejka bramki: oczekujące na górze, pełne parametry, wynik, zatwierdź / odrzuć |
| Detekcje | `#/o/<op>/detections?c=<ref>` | kandydaci: etap, walidacja (lista sprawdzeń), backtest, emulacja, artefakty z treścią |
| Pokrycie | `#/o/<op>/coverage?layer=&t=<T…>` | macierz ATT&CK (taktyki × techniki) w czterech warstwach: telemetria, reguły, hunty, luki |
| Środowisko | `#/o/<op>/environment` | źródła, zdalne klastry, sondy z atrybutami widoczności, źródła danych, pokrycie hostów z listą brakujących |
| Wiedza | `#/o/<op>/knowledge?tab=facts\|assets` | fakty (autor, data, ważność, odwołanie), zasoby; dodaj / odwołaj fakt |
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
| `--border` / `--border-strong` | `#1f3a57` / `#2f5278` | `#d0d8e2` / `#aab6c4` |
| `--text` / `--text-2` / `--text-3` | `#e6edf5` / `#a9b8c8` / `#8496aa` | `#0b1b2b` / `#3f5165` / `#586a7e` |
| `--accent` (marka) | `#42f175` | `#0e9f4c` (wypełnienia), tekst `#0a6e35` |
| `--link` | `#7cc4ff` | `#0b5cad` |

**Kolory semantyczne.** Kolor odpowiada na pytanie „co wymaga uwagi", nie „co się udało".
Każdy stan ma kolor **i** ikonę **i** etykietę tekstową.

| Znaczenie | Wartości | Ciemny | Jasny | Ikona |
|---|---|---|---|---|
| Werdykt | potwierdzona | `#ff7a7a` | `#c0262d` | ◆ |
| | odrzucona | `#5ad19a` | `#1b7f4d` | ○ |
| | nierozstrzygnięta | `#f5b942` | `#8a5a00` | ◐ |
| | w toku / otwarta | `#6fb3ff` / `--text-3` | `#1d5fbf` / `--text-3` | ◌ |
| Waga ustalenia | krytyczna · wysoka · średnia · niska · info | `#ff4d6d` · `#ff8a4c` · `#f5b942` · `#6fb3ff` · szary | `#b3123a` · `#b4480a` · `#8a5a00` · `#1d5fbf` · szary | słupki 4…0 |
| Luka (każdy rodzaj) | sonda · hosty · źródło danych · pole · retencja · inne | `#b794f6` | `#6b3fc4` | przekreślone oko + ikona rodzaju |
| Status zapytania | ok | `#5ad19a` | `#1b7f4d` | ✓ |
| | odrzucone (zakres, polityka, walidacja, budżet) | `#f5b942` | `#8a5a00` | ⊘ |
| | błąd | `#ff7a7a` | `#c0262d` | ✕ |
| | niepełne klastry | `#b794f6` | `#6b3fc4` | przekreślone oko |
| Akcja | oczekuje · zatwierdzona · wykonana · odrzucona · błąd | bursztyn · niebieski · zielony · szary · czerwony | jw. | zegar · ✓ · ✓✓ · ⊘ · ✕ |

Fiolet jest zarezerwowany dla **braku widoczności** (luki, niepełne klastry, atrybut sondy
`unknown`) — w całym UI oznacza to samo: „tego nie widzieliśmy", nie „tego nie było".
Hipoteza `nierozstrzygnięta` z luką pokazuje obok werdyktu fioletowy znacznik luki; nigdy nie
wygląda jak „odrzucona".

**Klauzula.** Pasek na samej górze pokazuje najwyższą klauzulę obiektów na ekranie; każdy
panel szczegółów i każda karta operacji ma własny znacznik klauzuli. Poziomy pochodzą z
konfiguracji (`classification.levels`), kolor rośnie z indeksem poziomu.

## 5. Zasady interakcji

**Klawiatura** (pełna lista pod `?`):

| Skrót | Działanie |
|---|---|
| `Ctrl/⌘+K` | paleta poleceń: operacje, ekrany, misje, akcje, przełączniki |
| `g` potem `d m l a t c e k i r q` | pulpit, misje, ledger, akcje, detekcje, pokrycie, środowisko, wiedza, wywiad, raporty, jakość |
| `g o` | lista operacji |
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

**Zapisy.** Tylko istniejące endpointy z RBAC: nowa misja, notatka/wskazówka, trop, fakt,
decyzja o akcji, wiadomość czatu. Przycisk, do którego rola nie wystarcza, jest widoczny, ale
nieaktywny, z wyjaśnieniem wymaganej roli. Token (tryb `api.auth: token`) wpisuje się w oknie
UI, trzymany jest w `sessionStorage` i nigdy nie jest wyświetlany.

**Bezpieczeństwo treści.** Tekst od agentów i z danych jest wstawiany wyłącznie jako tekst.
Linki zewnętrzne (Kibana, Arkime) otwierają się w nowej karcie z `rel="noopener noreferrer"`;
adres z danymi logowania nigdy nie jest pokazywany (odcina go API).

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

Sekcja uzupełniana po zbudowaniu — patrz niżej „Zrzuty ekranu" i „Co sprawdzono".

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
