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
- Niestabilny test integracyjny `tests/integration/test_ldap.py::test_outages_are_outages_not_refusals`.
- Trwałe usuwanie operacji z danymi (retencja): osobna decyzja, dziś tylko archiwizacja.
- Operacja po samym discovery ma już wpisy w ledgerze, więc nie da się jej usunąć, tylko
  zarchiwizować: rozważyć, czy zapytania discovery mają blokować usuwanie.
- Utrwalenie mostu `vmbr2` labu pilotażowego w konfiguracji Proxmoksa: czeka na decyzję
  właściciela.
