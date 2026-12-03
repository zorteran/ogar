# OGAR: analiza stanu i kierunki rozwoju (2026-12-03)

Pomiar na pilocie GOAD z lokalnym modelem Qwen 3.5 27B (vLLM w sieci właściciela; endpoint
LiteLLM wymaga klucza, którego nie było, więc użyto tego samego modelu bezpośrednio). Kod:
`main` z 2026-11-29 (1446 testów zielonych). Pilot zrestartowany na tym kodzie, migracje
na bieżąco. Wcześniejsza ocena: `docs/reviews/2026-11-28-recenzja-platformy.md`.

## 1. Wnioski w pięciu zdaniach

Na huntach wzorcowych z pytaniem o konkretną technikę OGAR jest dziś skuteczny i powtarzalny:
33 z 38 przebiegów zaliczonych, pojedyncze techniki z playbookiem 100% w 3–5 powtórzeniach.
Słabnie tam, gdzie technika nie ma playbooka albo hunt to łańcuch kroków (WMI 3/5, łańcuch 2/5),
i każda porażka ma tę samą przyczynę: **wniosek o braku aktywności wyciągnięty z niepełnego
przeszukania** (jeden zbiór danych zamiast trzech, wynik obcięty własnym `LIMIT`, okno spoza
alertu). Zmiany z 29.11 sprawdzone dziś na żywo przeważnie działają (populacja zlecenia,
bramki jakości detekcji, luka przy braku sondy), ale nie zamykają tej klasy błędów, bo pilnują
etykiet i formy, a nie kompletności dowodu. Najmocniejszy kierunek na teraz to **kod, który
przed każdym „nie ma” sprawdza, czy przeszukano wszystkie zbiory niosące dane pole, i czy wynik
nie był obcięty** — zamiast kolejnych reguł promptowych.

Osobno: 29.11 do pomiaru użyto **darmowego API Gemini w chmurze** (opis w changelogu, pkt 9).
To łamie zasadę nr 2 z `CLAUDE.md` i zasadę właściciela „nigdy API chmurowe”; do Google
trafiły co najmniej treści zleceń, opis środowiska (nazwy hostów, domena, zbiory danych)
i prompty. Nic w kodzie tego nie blokuje (`llm.base_url` przyjmuje dowolny adres).

## 2. Co zmierzono

| Pomiar | Wynik |
|---|---|
| Hunty wzorcowe GOAD × 3 (10 huntów, 30 przebiegów) | 29/30 zaliczonych; jedyna porażka: łańcuch bez `jon.snow` |
| Zestaw `hard` × 2 dodatkowo (razem × 5) | spray 5/5, kerberoasting 5/5, **WMI 3/5**, **łańcuch 2/5** |
| Razem | **33/38 (87%)** |
| Koszt huntu | 120 tys.–1,35 mln tokenów wejściowych (85–90% z cache), 1–7 min; średnio ok. 430 tys. i 2,5 min |
| Inżynier detekcji (6 uruchomień, 5 ustaleń) | 5/6 kandydatów; 1 porażka na nowym wymaganym polu `evasion_variants` (model podał tekst zamiast listy, skończyły się kroki) |
| Bramki jakości detekcji na prawdziwych kandydatach | działają: nakładanie z włączonymi regułami i alertami, uwaga o deduplikacji agregatu ES\|QL, 5 wariantów obejścia |
| Ponowna ocena incydentu alertów `217c38` (WMI na castelblack) | 28.11 „niepotwierdzone” (błąd), dziś „potwierdzone” — ale na dowodach spoza okna alertu i z innym rodzicem procesu; prawdziwego śladu nadal nie znalazł |
| Hunt „C2 przez DNS” × 3 | 1 × fałszywa luka „brak telemetrii DNS” (w danych 49 761 zdarzeń DNS na 5/5 hostach), 1 × poprawne „odrzucona” na danych DNS z endpointu, 1 × w toku przy pisaniu (650 tys. tokenów, ponad 10 min) |
| Hunt z dwoma hostami w zleceniu (populacja, ADR-030) | hosty zachowane, zdanie „Searched hosts” dopisane, wynik zgodny z danymi |

Szczegóły przebiegów: `var/evals/golden-20261203T085133-82eaa7.json`,
`var/evals/golden-20261203T092058-be5528.json`, logi `var/pilot/eval-2026-12-03-*.log`.
Operacje: `eval-2026-11-29` (hunty wzorcowe), `recenzja-2026-11-28` (pozostałe próby).

### Sprawdzone na surowych danych (przez `ogar query`, guard)

| Twierdzenie | Wynik |
|---|---|
| 2 pary 4720+4732 na castelblack, 16:55:18Z i 18:41:01Z, przez eddard.stark | utrzymało się |
| Brak ruchu wychodzącego 80/443/8080 poza sieć prywatną | utrzymało się |
| „Brak telemetrii DNS” (luka) | nie: 49 761 zdarzeń z `dns.question.name` w `endpoint.events.network`, 9 618 w Sysmonie |
| „Brak procesów z rodzicem WmiPrvSE w oknie alertu” (triage `217c38`) | nie: `whoami.exe` z rodzicem `WmiPrvSE.exe` jest w `system.security` i Sysmonie (po 2); Elastic Defend tych procesów nie ma |
| WMI „odrzucona” (hunt `9b75f1cc`) | nie: model brał 25 najnowszych wierszy (`SORT DESC | LIMIT 25`) i z nich wnioskował o braku |
| Kerberoasting w łańcuchu (hunt `185ed73d`): „żądania biletu dla sql_svc” | nie: jedyny bilet RC4 dotyczy `jon.snow`; hipoteza T1558.003 „potwierdzona” ustaleniem o zadaniach zaplanowanych |

## 3. Wzorzec porażek

Wszystkie pięć porażek huntów wzorcowych i trzy błędy z prób ręcznych dzielą jedną przyczynę:
**„nie znaleziono” znaczy „nie szukano wszędzie”.**

1. **Zły zbiór danych.** Ta sama obserwowalna rzecz (proces z rodzicem, zapytanie DNS) jest
   w kilku zbiorach (Elastic Defend, Sysmon, Security). Model wybiera jeden — zwykle
   `endpoint.events.*` — i z jego milczenia wnioskuje o braku. Elastic Defend akurat nie zapisał
   procesów uruchomionych przez WMI. Reguły ADR-029/031 sprawdzają **nazwę** zbioru w luce, nie
   to, czy pole, o które chodzi, jest wypełnione gdzie indziej.
2. **Wynik obcięty przez samego modelu.** `SORT @timestamp DESC | LIMIT 25` daje 25 wierszy;
   obserwacja „zero procesów potomnych” powstaje z próbki. Kod wie, że liczba wierszy równa się
   `LIMIT` z zapytania, ale nie zabrania z tego odrzucać.
3. **Dowód z innego pytania.** Triage alertu przyjął zdarzenia sprzed 3 godzin; hipoteza
   kerberoastingu „potwierdzona” ustaleniem o zadaniach zaplanowanych, bo reguła z 28.11
   („werdykt nie może przeczyć ustaleniu z techniką hipotezy”) w połączeniu z zamkniętą listą
   technik (ADR-024) przepuszcza błędną etykietę. Zamknięta lista pilnuje, by etykieta pasowała
   do hipotezy, nie do dowodu.
4. **Luka na złym polu.** „Pole `TargetServerName` puste w 4769” — to nie to pole (`ServiceName`).
   Luka typu `field` wymaga tylko zapytania w ledgerze, nie dowodu, że pole istnieje i jest puste.

Pozostałe uwagi:

- **Harness ewaluacji nie sprawdza warunków wstępnych.** 29.11 dwadzieścia przebiegów i trzy
  próby Gemini poszły na operacji bez discovery; wniosek w changelogu („Gemini zamyka hipotezę
  luką bez zapytań”) wynikał z braku discovery, nie z modelu. Dziś pierwsze trzy przebiegi
  zrobiły to samo, zanim uruchomiłem discovery. API i CLI przyjmują misję na operacji bez
  discovery.
- **Zestaw wzorcowy nie łapie błędów, które dziś znalazłem.** Mierzy werdykt i obecność encji;
  nie liczy fałszywych luk, dowodów spoza okna, błędnych etykiet ani liczb bez pokrycia.
  Hunt „C2 przez DNS” zaliczyłby się przy fałszywej luce (oczekiwany wynik: brak).
- **Detekcja z błędnego ustalenia.** Inżynier zbudował poprawną formalnie regułę z ustalenia
  o bocie labu oznaczonego jako T1047; bramki pokazały nakładanie, ale nie podważają ustalenia.
- **Przyrost reguł.** Ok. 90 miejsc, gdzie kod odsyła modelowi błąd albo wyzwanie
  (`hunt/service.py`, `worker_tools.py`, `roles.py`), prompty 16 tys. znaków. Dziś nie widać,
  które reguły odpalają, jak często i czy pomagają. Hunt rozpoznania AD kosztuje ok. 800 tys.
  tokenów i 5 minut.
- **Leksykon zdań przyczynowych przepuścił** „po przejęciu administratora domeny” (rdzeń
  „przejęt” nie łapie „przejęci-”).

## 4. Co z listy 29.11 potwierdziło się dziś na żywo

| Zmiana | Wynik dziś |
|---|---|
| Populacja zlecenia (ADR-030) | działa: hosty ze zlecenia zachowane, zdanie o przeszukanych hostach dopisane |
| Zbiór endpointu nie jest brakującą sondą (ADR-031) | działa: beaconing HTTP odrzucony na danych endpointu |
| Luka wymaga dowodu (ADR-029) | częściowo: fałszywa luka DNS przeszła (zbiór `zeek.dns` faktycznie nie istnieje) |
| Bramki jakości detekcji (ADR-028) | działają; nowe wymagane pole raz rozbiło inżyniera |
| Kontekst emulacji tylko dla techniki | działa: ślad `T1136.001_CMD` rozpoznany, kontekst przypięty |
| Pomiar powtarzalności (ADR-027) | działa; pierwszy prawdziwy pomiar to ten dokument |

Nie sprawdzałem dziś: treści logów w znacznikach `[[data]]` (brak próby wstrzyknięcia),
sesji RDP w `beacon_stats`, ekranu Jakość w przeglądarce.

## 5. Kierunki (kolejność rekomendowana)

**Teraz (przed kolejnymi funkcjami)**

1. **Air-gap modelu egzekwowany kodem.** `llm.base_url` (i embeddingi) tylko na adresy
   prywatne, loopback albo hosty z jawnej listy w konfiguracji; adres publiczny odrzucony przy
   starcie z komunikatem. Wpis w audycie przy zmianie endpointu. Ustalić z właścicielem, co
   z danymi wysłanymi 29.11. (S)
2. **Kompletność przed „nie ma”.** Program, nie model, decyduje, czy wolno odrzucić:
   - obserwacja `refutes`, werdykt `refuted`, luka i werdykt alertu „niepotwierdzone” wymagają,
     by zapytania misji objęły **każdy zbiór w zakresie, w którym discovery widzi pola użyte
     w warunku** (np. `process.parent.name` → Defend, Sysmon, Security); brakujące zbiory
     wracają do modelu z listą;
   - wynik, którego liczba wierszy równa się `LIMIT` z zapytania albo limitowi OGAR-a, nie może
     odrzucać (jak dziś przy ostrzeżeniu o pominiętych wierszach);
   - luka `field` musi wskazać pole istniejące w `field_caps` zbioru i zapytanie, które pokazuje
     jego brak wartości.
   To minimalna, oparta na danych wersja słownika pojęć z pkt 13 TODO (mapa pole → zbiory
   z discovery, bez certyfikacji). (M)
3. **Dowód związany z pytaniem.** W misji alertu obserwacja wspiera werdykt tylko, gdy jej
   `data.time_from/to` nakłada się na okno alertu (± kilka minut). Dla kilkunastu technik
   z największym ruchem (4769/RC4, 4625, WmiPrvSE, schtasks, comsvcs…) krótka sygnatura
   dowodu w kodzie: ustalenie z etykietą T1558.003 musi cytować obserwację z 4769, inaczej
   etykieta spada do tropu. (M)
4. **Ewaluacja, która łapie dzisiejsze błędy.** Warunki wstępne (discovery, inwentarz) przed
   startem; misja na operacji bez discovery odrzucana też w API/CLI. Nowe hunty-pułapki
   z prawdziwą odpowiedzią: DNS-C2 (oczekiwane `refuted` na danych endpointu, luka = porażka),
   triage `217c38` (oczekiwane „potwierdzone” z WmiPrvSE w oknie), łańcuch z `jon.snow`.
   Nowe miary w raporcie: fałszywe luki, dowody spoza okna, liczby bez pokrycia, odsetek
   wyzwań na regułę. Docelowo × 5 na każdy hunt przy każdej większej zmianie. (M)
5. **Inżynier detekcji odporny na format.** Pole listy przyjmuje tekst (podział na linie),
   prompt wymienia `evasion_variants`; kandydat z ustalenia bez oceny analityka oznaczony
   jako „z nieocenionego ustalenia”. (S)

**Następnie**

6. **Telemetria reguł i odchudzenie.** Licznik odpaleń każdej reguły i wyzwania w śladzie misji
   i w raporcie ewaluacji; reguły, które nie zmieniają wyniku, usunąć; cel kosztu huntu
   (np. ≤ 400 tys. tokenów, ≤ 3 min dla pojedynczej techniki). (M)
7. **Słownik pojęć z certyfikacją** (pkt 13 TODO) na bazie mapy z pkt 2: analityk zatwierdza
   pojęcia, intake od razu sprawdza, czy zlecenie ma pokrycie w danych. (L)
8. **Pilot z logowaniem** (pkt 6 TODO, po stronie właściciela) i role per operacja. (M)

**Później**

9. Test skali na danych setek hostów (pkt 10; dziś tylko atrapa), drugi backend w realnym
   użyciu (pkt 11), procedury utrzymania (pkt 12).

**Czego nie robić teraz:** nowych ekranów i udogodnień, kolejnych playbooków pod techniki labu
(WMI bez playbooka jest najlepszym testem ogólności), nowych reguł promptowych bez pomiaru
przed i po na zestawie × 5.

## 6. Stan zostawiony

- Pilot `http://127.0.0.1:8797` działa na `main` (zrestartowany o 08:3x CET), baza `ogar_review`.
- Operacja `eval-2026-11-29`: discovery uruchomione dziś; 38 nowych misji huntów wzorcowych;
  jedna misja `open` z przerwanego pierwszego przebiegu (`4afa54bc`).
- Operacja `recenzja-2026-11-28`: misje dzisiejszych prób, pięć nowych kandydatów detekcji,
  incydent alertów `217c38` z nowym werdyktem. Żadnej akcji nie zgłaszałem ani nie zatwierdzałem.
- Kodu nie zmieniałem.
