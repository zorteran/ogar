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

## Z recenzji platformy (2026-11-28)

Źródło: `docs/reviews/2026-11-28-recenzja-platformy.md`. Kolejność jak w recenzji; robimy po kolei.

**Przed pilotem w prawdziwym SOC-u**

6. Przełączyć pilota na logowanie (`api.auth: token`, konto zakłada właściciel; opis w
   `docs/DEPLOYMENT.md`); role per operacja. Reszta punktu zrobiona 2026-11-28.

**Następny kwartał**

8. Bramki jakości detekcji: nakładanie z włączonymi regułami i alertami, zgodność opisu
   z zapytaniem, lista wariantów omijania, deduplikacja alertów. (M)
9. Pomiar powtarzalności: każdy hunt wzorcowy 5 razy, raport rozrzutu werdyktów; zestaw wzorcowy
   spoza GOAD i techniki bez playbooka. (M)
10. Test skali na odtworzonych danych kilkuset hostów: co gubią streszczenia top-N i limit
    1000 wierszy. (L)

**Później**

11. Drugi backend w realnym użyciu (OpenSearch przechodzi kontrakt, pilot zna tylko Elastica);
    Splunk i Sentinel wprost poza zakresem w README. (L)
12. Procedura aktualizacji i rotacji kluczy, trwały rejestr zadań i historia czatu. (S–M)

**Mniejsze z recenzji**

- Odsiew alertów: werdykt incydentu trafia do wszystkich członków, także gdy część sygnatur
  opisuje coś innego; sprawdzić trafność na większej próbie. Reguły z logów (`log_rule`) nadal
  czekają na człowieka.

- Intake zawęża hipotezę do części hostów (np. tylko kontrolery domeny), przez co werdykt
  dotyczy węższego pytania niż zlecenie; ustalenie bywa błędne mimo poprawnej etykiety
  techniki (aktywność bota jako T1047). Reguła o tropach łagodzi tylko pierwszy skutek.
- Indeks literałów z paczki Atomic do rozpoznawania śladów emulacji jest wyłączony (szum:
  „System32"); wymaga ostrzejszych kryteriów.

- Analityka sesji RDP liczy zdarzenia, nie sesje („123 sesje co 34,6 s" przy 62 sesjach).
- Treść z logów (linie poleceń, nazwy DNS) trafia do modelu bez oznaczenia jako dane niezaufane.
- Reguła „brak sondy ⇒ luka" zależy od modelu, gdy hipoteza wskazuje zbiór rodziny endpoint.
- Fałszywe i spekulacyjne luki (np. „brak agenta na kontrolerach" przy pokryciu 5/5).
- Czat po odmowie zatwierdzenia proponuje misję, której misja wykonać nie może.
- Nazwa szybkiej operacji w czasie lokalnym przy UI w UTC; chińskie znaki w hipotezie; testy
  Atomic pobierające skrypt z internetu bez oznaczenia; etykiety dostępności przycisków.

**Wstrzymane do czasu punktów 1–5 (rada recenzenta, przyjęta):** nowe ekrany i udogodnienia
(w tym zatwierdzanie wsadowe poniżej), kolejne rodzaje raportów, nowe playbooki pod techniki
odtwarzane w labie, poluzowanie reguły „wyjaśniony" jako werdyktu (jako dyspozycja odsiewu weszło w ADR-026), triage alertów w cronie.

## Z przebiegu end-to-end (2026-11-28), jeszcze otwarte

- Poluzowanie reguły „wyjaśniony" dla kolejki alertów (oparcie na technikach reguły z SIEM-a);
  czeka na decyzję właściciela, patrz ADR-023.
- Relacja „powiązane" grup alertów łączy po emulacji kilkanaście grup na host: zawęzić albo
  grupować w jeden incydent.
- Kontekst emulacji na ustaleniu wymienia wszystkie emulacje hosta w oknie: zawęzić do techniki
  albo do czasu zdarzeń z dowodów.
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
