# ADR-018: Deterministyczny profil zasobu

Status: przyjęty · Data: 2026-11-27 · Rozszerza: ADR-013, ADR-016 · Weryfikacja: patrz changelog

## Kontekst

Pytanie, na które analityk odpowiada przy prawie każdym ustaleniu, brzmi „czy to dla tego hosta
normalne?". OGAR miał na to dwie odpowiedzi, obie słabe:

- baseline środowiska (top talkers, usługi, cele…) mówi, co jest częste w całej sieci, nie co
  robi konkretna stacja;
- fakt analityka (ADR-013/016) opisuje oczekiwane zachowanie słowami — model porównuje je
  z danymi sam, a więc niedeterministycznie.

ADR-016 odłożył „baseline per zasób" jako osobny mechanizm. To jest ten mechanizm.

## Decyzja

- **Profil zasobu** (`dco/asset_profile.py`) liczy program, nie LLM. Dla adresu IP: porty i cele
  ruchu wychodzącego, porty i źródła przychodzącego, pytane nazwy DNS. Dla hosta: procesy,
  procesy nadrzędne, konta, cele i porty. Każdy aspekt to jedno zapytanie grupujące przez
  `EventService` — działa na ES|QL i na drodze `_search`, na każdym źródle w zakresie osobno,
  z wierszem w ledgerze i dowodem.
- Profil **referencyjny** zapisuje człowiek, wybierając okno, które uważa za czyste
  (`ogar baseline asset-compute --entity … --from … --to …`). Węzeł grafu środowiska
  `asset_profile`, w zakresie operacji.
- **Porównanie** (`compare_profiles`) jest czystą funkcją: wartości obecne teraz, a nieobecne
  w referencji, to „nowe"; odwrotnie — „zniknęły".
- Narzędzie workera `asset_profile(entity)` liczy profil w oknie misji i, jeśli referencja
  istnieje, podaje, co jest nowe. Model dostaje wynik porównania, nie robi go sam.

### Granice tego, co wolno z profilu wywnioskować

- **Bez referencji nie ma „nowego" ani „normalnego".** Narzędzie mówi to wprost w wyniku;
  opisuje wtedy tylko, co zasób robił w oknie.
- Aspekt obcięty limitem (200 wartości) w referencji nie dowodzi, że wartość jest nowa: trafia do
  „możliwe, że nowe", osobno. Obcięty aspekt bieżący nie dowodzi, że coś zniknęło.
- Aspekt pominięty (brak pól, odrzucone zapytanie, klaster nie odpowiedział) jest wymieniony jako
  nieporównany. Brak zdarzeń to „nic nie pasowało, nie dowód nieobecności".
- Profil nie ocenia. „Nowy cel" to obserwacja do interpretacji, nie ustalenie; profil niczego
  nie wycisza ani nie podnosi ważności sam z siebie.

## Alternatywy odrzucone

- **Profil liczony automatycznie z całego okna operacji jako referencja.** Okno operacji zwykle
  zawiera incydent; referencja z incydentem w środku uznałaby go za normę.
- **Profil dla wszystkich zasobów naraz.** Tysiące hostów × pięć zapytań; a potrzebny jest
  profil kilku zasobów, których dotyczy hipoteza albo które są terenem kluczowym.
- **Model statystyczny (odchylenia liczności).** Przy oknach rzędu dni i małych licznościach daje
  fałszywą precyzję; porównanie zbiorów jest zrozumiałe i sprawdzalne ręcznie.
- **Profil w bazie wiedzy środowiska (jak fakty).** Zapytania są ograniczone zakresem operacji —
  profil policzony w jednej operacji nie powinien po cichu stawać się wiedzą innej.

## Konsekwencje

- Jedno wywołanie narzędzia to pięć zapytań na źródło z budżetu intencji.
- Profil sieci `network` ma teraz 15 narzędzi (było 14) — górna granica „mało narzędzi na
  profil" została podniesiona o jeden; kolejne narzędzie powinno zastąpić któreś z istniejących.
- Referencję trzeba odświeżać po zmianach w środowisku; ma datę i okno, raport je pokazuje.
