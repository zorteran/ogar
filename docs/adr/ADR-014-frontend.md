# ADR-014: Frontend — moduły ES bez builda i bez zależności

Status: przyjęty · Data: 2026-11-26 · Zastępuje: ADR-005 (utrzymuje jego zasadę, zmienia skalę)

## Kontekst

UI z Etapu 1 (jeden `index.html`, `app.js` 18 KB, Cytoscape) przestało wystarczać: produkt ma
kilkanaście widoków (operacje, misje z grafem huntu, ledger, bramka akcji, detekcje, pokrycie
ATT&CK, środowisko, wiedza, raporty, ślady agentów, czat), a użytkownik pracuje w nim cały
dzień. ADR-005 sam zapowiadał powrót do tematu „przy rozroście UI".

Ograniczenia, których nie wolno naruszyć:

- **air-gap** — zero żądań poza własną aplikację, zero CDN, zero fontów z sieci; cokolwiek
  pobieranego przy budowaniu musi przejść przez `scripts/fetch_offline_bundle.sh`;
- **paczkowanie** — `pip install` wheela ma dać działające UI; hatchling pakuje cały
  `src/ogar` (w tym `web/`), więc pliki statyczne w repozytorium trafiają do wheela bez
  dodatkowej konfiguracji;
- **audyt** — każdy plik wysyłany do przeglądarki analityka w sieci izolowanej ktoś musi móc
  przeczytać.

## Decyzja

1. **Zero kroku budowania, zero zależności.** `src/ogar/web/` to ręcznie pisane moduły
   ES (`<script type="module">`), CSS z własnościami niestandardowymi i dwa pliki JSON z
   tekstami. Przeglądarka ładuje je wprost; nie ma Node.js, npm, bundlera ani transpilacji.
   To, co jest w repozytorium, jest tym, co trafia do wheela i do przeglądarki.
2. **Bez frameworka.** Jeden pomocnik `h()` tworzy węzły DOM; widok to funkcja
   `view(ctx) → Node`. Stan aplikacji żyje w adresie URL (routing po `#/…`), a dane w krótkim
   cache'u żądań. Zmiana adresu przerysowuje widok, zachowując przewinięcie i fokus.
3. **Graf huntu jako własny SVG**, bez biblioteki. Cytoscape (373 KB) zostaje usunięty.
4. **Fonty systemowe** (stos `system-ui` i `ui-monospace`), ikony jako wbudowane ścieżki SVG.
5. **Teksty w `i18n/pl.json` i `i18n/en.json`**; język startowy z `settings.language`
   (`GET /api/session`), przełączany w UI.
6. **Treść z danych i od agentów wyłącznie jako tekst.** W kodzie UI nie ma `innerHTML`,
   `outerHTML`, `insertAdjacentHTML`, `document.write` ani `eval`; Markdown raportów renderuje
   własny parser tworzący węzły DOM i przepuszczający tylko linki `http(s)`. Pilnuje tego test.
7. **Backend dostaje wyłącznie odczyty.** Nowe endpointy (`/api/session`, `summary`,
   `hunt-nodes`, filtry ledgera, `inventory`, `intel`, `schedules`, `diff`, `artifacts`,
   `evals`, `reports/{kind}`) niczego nie zapisują poza wymaganym wierszem audytu raportu;
   zapisy analityka idą istniejącymi ścieżkami z RBAC, akcje — przez bramkę actuatora.

## Uzasadnienie

- **Air-gap i audyt.** Framework z bundlerem to setki paczek npm do przeniesienia, sprawdzenia
  i odtwarzalnego zbudowania w sieci izolowanej albo commitowany artefakt, którego nikt nie
  czyta. Tu audytor czyta ten sam kod, który wykonuje przeglądarka (ok. 30 plików).
- **Paczkowanie.** Brak builda oznacza brak rozjazdu „źródła vs zbudowane" i brak nowego kroku
  w `fetch_offline_bundle.sh`. Skrypt nie wymaga zmian, bo UI niczego nie pobiera.
- **Skala.** Widoki są w większości tabelą z filtrami i panelem szczegółów. Reaktywność
  drobnoziarnista nie jest potrzebna; przerysowanie widoku z cache'em żądań jest
  natychmiastowe przy tych rozmiarach danych (setki wierszy, limit API 1000).
- **Graf.** Graf huntu nie jest dowolnym grafem: to warstwy hipoteza → intencja → obserwacja →
  ustalenie / luka / trop. Układ warstwowy liczony deterministycznie (kolumna = rodzaj, wiersz
  = kolejność w drzewie) jest czytelniejszy niż układ siłowy czy `breadthfirst` i nie „skacze"
  przy aktualizacji na żywo. Własny SVG daje też to, czego biblioteka canvasowa nie daje:
  węzły w drzewie dostępności (fokus z klawiatury, `aria-label`), kolory z tych samych tokenów
  CSS co reszta UI w obu motywach, zero kodu obcego. Koszt: ok. 300 linii.
- **Fonty.** Font sieciowy jest wykluczony, a dołączanie plików fontów to dodatkowe licencje i
  megabajty w wheelu; stosy systemowe dają dobre kroje na każdym systemie analityka.

## Alternatywy odrzucone

- **React/Vue/Svelte + Vite, artefakt commitowany.** Najlepsza ergonomia przy dużym zespole
  frontendowym, ale: łańcuch npm w air-gapie, artefakt nieczytelny dla audytu, drugi język
  narzędzi w projekcie pythonowym. Wracamy do tematu, gdy UI dostanie edycję współbieżną albo
  osobny zespół.
- **Preact/htm lub Alpine jako jeden zvendorowany plik.** Bez builda, ale to wciąż kod obcy
  do audytu i aktualizacji, a zysk przy modelu „widok = funkcja" jest mały.
- **Zostawić Cytoscape.** 373 KB dla układu, który i tak trzeba by pisać samemu (warstwy),
  rysowanie na canvasie bez dostępności i bez tokenów CSS.
- **htmx / renderowanie po stronie serwera.** Wymagałoby szablonów w backendzie; API ma zostać
  niezależne od UI (MCP i CLI korzystają z tych samych usług).

## Konsekwencje

- Brak typów i komponentów z frameworka: dyscyplinę trzymają konwencje (`js/ui.js` jako jedyne
  miejsce komponentów, `css/tokens.css` jako jedyne miejsce kolorów) i testy:
  `tests/unit/test_web_static.py` sprawdza brak zewnętrznych adresów i wstrzykiwania HTML,
  zgodność kluczy PL/EN oraz to, że każdy klucz użyty w kodzie istnieje.
- Testy zachowania UI są ręczne (przeglądarka na danych labu, lista w `docs/UX.md`); testów
  przeglądarkowych w CI nie ma, bo wymagałyby pobierania przeglądarki.
- Wymagane są przeglądarki z modułami ES, `fetch` ze strumieniem i CSS `:has()`/`color-mix()`
  (Firefox ESR 128+, Chromium 111+). Starszych nie wspieramy.
- Nagłówek CSP (`default-src 'self'`) pozostaje bez zmian i nadal blokuje wszystko spoza
  aplikacji — to druga, niezależna od kodu UI, warstwa reguły air-gap.
