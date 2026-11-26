# ADR-005: UI bez kroku budowania

Status: zastąpiony przez [ADR-014](ADR-014-frontend.md) (zasada „bez builda” utrzymana) · przyjęty (Etap 1) · Data: 2026-11-25 · Zmienia: stack frontendu z ADR-001

## Kontekst
Specyfikacja wstępna zakładała Next.js (static export) + Tailwind. UI Etapu 1 to kilka widoków:
operacje, misje, przebieg na żywo (SSE), graf, ustalenia z dowodami, ledger, raport.

## Decyzja
Statyczne HTML + CSS + czysty JavaScript w `src/ogar/web/`, serwowane przez FastAPI.
Cytoscape.js jest zvendorowany (`web/vendor/`, licencja MIT). Brak Node.js, npm i bundlera.

## Uzasadnienie
- **Air-gap:** łańcuch Next.js to setki paczek npm do przeniesienia i audytu w sieci izolowanej;
  tu przenosimy jeden plik biblioteki.
- **Zestaw wynośny:** jeden obraz Pythona, bez etapu budowania frontendu.
- Skala UI nie uzasadnia frameworka; strona nie wykonuje żadnych żądań poza własnym API.

## Konsekwencje
- Brak komponentów i typów — przy rozroście UI (tryb DCO, praca zespołowa) wrócimy do tematu;
  API jest niezależne od frontendu, więc wymiana jest możliwa bez zmian w backendzie.
- Treść od agentów i z danych jest wstawiana wyłącznie jako tekst (`textContent`), nigdy jako
  HTML; renderer Markdown raportu tworzy węzły DOM i przepuszcza tylko linki http(s).
