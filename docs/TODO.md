# TODO

Lista rzeczy do zrobienia, które nie mają jeszcze swojego etapu ani ADR. Zrobione pozycje
przenosimy do `CHANGELOG.md` i usuwamy stąd.

## Od właściciela

- **Zatwierdzanie wsadowe w bramce (2026-11-28).** Na ekranie Akcje: zaznaczenie kilku akcji
  i jedna decyzja dla wszystkich (zatwierdź albo odrzuć). Do ustalenia przy projektowaniu:
  podgląd każdej zaznaczonej akcji przed potwierdzeniem, osobny wpis audytu na każdą akcję,
  co się dzieje, gdy jedna z serii się nie powiedzie (reszta idzie dalej, wynik per akcja),
  i czy emulacje wolno zatwierdzać wsadowo razem z innymi rodzajami. Ten sam wzorzec
  zaznaczania mógłby objąć archiwizację wielu operacji naraz.

## Z analizy 2026-12-03 (najpierw to)

Źródło: `docs/reviews/2026-12-03-analiza-kierunki.md` (pomiar na żywym modelu: 33/38 huntów
wzorcowych; wszystkie porażki to „nie znaleziono” z niepełnego przeszukania).

1. Air-gap modelu w kodzie: `llm.base_url` i embeddingi tylko na adresy prywatne, loopback albo
   jawną listę; adres publiczny odrzucony przy starcie. Właściciel decyduje, co z danymi
   wysłanymi 29.11 do darmowego API Gemini. (S)
2. Kompletność przed „nie ma”: odrzucenie, luka i „niepotwierdzone” w triage wymagają zapytań
   po każdym zbiorze w zakresie, który ma pola użyte w warunku (mapa pole → zbiory z discovery);
   wynik z liczbą wierszy równą `LIMIT` nie odrzuca; luka `field` musi wskazać pole istniejące
   w `field_caps` i zapytanie pokazujące brak wartości. (M)
3. Dowód związany z pytaniem: w triage obserwacja wspiera werdykt tylko w oknie alertu;
   krótkie sygnatury dowodu dla najczęstszych technik (np. T1558.003 wymaga 4769), inaczej
   etykieta spada do tropu. (M)
4. Ewaluacja łapiąca te błędy: warunki wstępne (discovery) w harnessie i w API; hunty-pułapki
   (DNS-C2 oczekiwane `refuted`, triage incydentu WMI, łańcuch z `jon.snow`); miary: fałszywe
   luki, dowody spoza okna, liczby bez pokrycia, wyzwania na regułę. (M)
5. Inżynier detekcji odporny na format (`evasion_variants` jako tekst → lista; pole w prompcie);
   oznaczenie kandydata z nieocenionego ustalenia. (S)
6. Telemetria reguł (odpalenia, wyzwania) w śladzie i w ewaluacji; usunąć reguły bez wpływu;
   cel kosztu huntu. (M)
7. Leksykon zdań przyczynowych: „przejęci-” (np. „po przejęciu”) obok „przejęt”. (S)

## Z recenzji platformy (2026-11-28)

Źródło: `docs/reviews/2026-11-28-recenzja-platformy.md`. Kolejność jak w recenzji; robimy po kolei.

**Przed pilotem w prawdziwym SOC-u**

6. Przełączyć pilota na logowanie (`api.auth: token`, konto zakłada właściciel; opis w
   `docs/DEPLOYMENT.md`); role per operacja. Reszta punktu zrobiona 2026-11-28.

**Następny kwartał**

8. Bramki jakości detekcji sprawdzone 2026-12-03 na pięciu prawdziwych kandydatach (nakładanie,
   deduplikacja, warianty obejścia działają); jedna porażka inżyniera na formacie
   `evasion_variants` — patrz analiza 2026-12-03, pkt 5.
9. Pomiar powtarzalności zrobiony 2026-12-03 (`hard` × 5: spray 5/5, kerberoasting 5/5,
   WMI 3/5, łańcuch 2/5). Wynik Gemini z 29.11 („luka bez zapytań”) wynikał z braku discovery
   na operacji `eval-2026-11-29`, nie z modelu.

**Później**

11. Drugi backend w realnym użyciu (OpenSearch przechodzi kontrakt, pilot zna tylko Elastica);
    Splunk i Sentinel wprost poza zakresem w README. (L)
12. Procedura aktualizacji i rotacji kluczy, trwały rejestr zadań i historia czatu. (S–M)
13. Słownik pojęć SIEM-a certyfikowany przez analityka (kandydat po pkt 8–10; dodane
    2026-11-29). Pojęcie („nieudane logowanie", „start procesu", „żądanie biletu usługowego")
    mapowane per środowisko na zbiór danych, pola i wartości (np. `system.security` +
    `event.code` 4625; `MV_CONTAINS(event.action, "start")`), z autorem, stanem
    (proponowane / certyfikowane) i odwołaniem. Korzystają z niego `find_events`, workerzy
    i playbooki zamiast zgadywać pola i wartości (zarzut recenzji: zmyślone pola, pomylone
    kody zdarzeń). W tym samym pakiecie:
    - sprawdzenie „czy da się na to odpowiedzieć" przed startem misji: pojęcia ze zlecenia
      bez pokrycia w danych od razu stają się luką, zanim model zacznie pracę;
    - guard dopuszcza w zapytaniu pola, które model widział w kontekście (wynik discovery,
      słownik, wcześniejsze wyniki), a nie tylko istniejące w `field_caps`;
    - korekty zatwierdzone przez analityka wracają do słownika.
    Inspiracja: NVIDIA Auto Ontology v1.3.0 (Apache-2.0; github.com/NVIDIA/auto-ontology):
    certyfikacja definicji, `check_answerable`, sprawdzanie SQL względem katalogu i tego, co
    pokazało wyszukiwanie. Nie jako zależność: tylko łączniki SQL (bez Elastica), osobny
    stos (Next.js, trzy serwisy, własny Postgres), domyślnie modele w chmurze. Przed
    projektowaniem przejrzeć ich `docs/architecture.md` (model certyfikacji); model danych
    projektujemy od zera pod zdarzenia, bez kopiowania kodu. (L)

**Mniejsze z recenzji**

- Odsiew alertów: werdykt incydentu trafia do wszystkich członków, także gdy część sygnatur
  opisuje coś innego; sprawdzić trafność na większej próbie. Reguły z logów (`log_rule`) nadal
  czekają na człowieka.

- Ustalenie bywa błędne mimo poprawnej etykiety techniki (aktywność bota jako T1047).
  Zawężenie hipotezy do części hostów jest w kodzie (ADR-030).
- Indeks literałów z paczki Atomic do rozpoznawania śladów emulacji jest wyłączony (szum:
  „System32"); wymaga ostrzejszych kryteriów.

**Wstrzymane do czasu punktów 1–5 (rada recenzenta, przyjęta):** nowe ekrany i udogodnienia
(w tym zatwierdzanie wsadowe poniżej), kolejne rodzaje raportów, nowe playbooki pod techniki
odtwarzane w labie, poluzowanie reguły „wyjaśniony" jako werdyktu (jako dyspozycja odsiewu weszło w ADR-026), triage alertów w cronie.

## Z przebiegu end-to-end (2026-11-28), jeszcze otwarte

- Poluzowanie reguły „wyjaśniony" dla kolejki alertów (oparcie na technikach reguły z SIEM-a);
  czeka na decyzję właściciela, patrz ADR-023.
- Relacja „powiązane" grup alertów łączy po emulacji kilkanaście grup na host: zawęzić albo
  grupować w jeden incydent.
- To samo zdarzenie Windows w dwóch zbiorach (`system.security`, `endpoint.events.security`):
  dziś tylko wskazówka w prompcie; rozważyć deduplikację w kodzie.
- Trafność technik przypisywanych ustaleniom zależy od modelu (dziś tylko prompt).
- Korekta treści ustalenia przez analityka (dziś tylko ocena z uzasadnieniem).
- Krok „Raport" i publikacja / weryfikacja emulacji w panelu „Co dalej" nie mają śladu w danych.
- Trwałe usuwanie operacji z danymi (retencja): osobna decyzja, dziś tylko archiwizacja.
- Operacja po samym discovery ma już wpisy w ledgerze, więc nie da się jej usunąć, tylko
  zarchiwizować: rozważyć, czy zapytania discovery mają blokować usuwanie.
- Utrwalenie mostu `vmbr2` labu pilotażowego w konfiguracji Proxmoksa: czeka na decyzję
  właściciela.
