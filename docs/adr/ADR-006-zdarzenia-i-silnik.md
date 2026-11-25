# ADR-006: Zdarzenia misji i silnik

Status: przyjęty (Etap 1) · Data: 2026-11-25 · Doprecyzowuje: „LISTEN/NOTIFY" z ADR-001

## Decyzja
- Każda zmiana w hunt graph zapisuje wiersz w `mission_event` (feed dla UI, odtwarzalna
  historia) i wiersz w `audit_log`, w tej samej transakcji co sama zmiana.
- Planner jest budzony przez **magistralę w procesie** (`hunt.events.EventBus`): silnik misji to
  jeden proces (planner + N workerów jako zadania asyncio), więc broker nie jest potrzebny.
- UI dostaje zdarzenia przez SSE, które czyta `mission_event` po rosnącym id (wznawialne przez
  `?after=`). Działa także wtedy, gdy silnik biegnie w innym procesie (CLI) niż API.
- Runda silnika: wybudzenie plannera → workery wykonują przydzielone intencje → gdy runda się
  uspokoi, po debounce kolejne wybudzenie. Każde wybudzenie to świeża sesja LLM nad bieżącym
  stanem; ciągłość daje graf i todolist, nie historia rozmowy.
- Gdy planner wyczerpie budżet wybudzeń albo przestanie przydzielać pracę, dostaje jedno
  wybudzenie „musisz rozstrzygnąć"; jeśli i to nie zamknie misji, program oznacza otwarte
  hipotezy jako `inconclusive` z powodem i zamyka misję (`forced_close` w metrykach).

## Dlaczego nie LISTEN/NOTIFY teraz
NOTIFY byłby potrzebny dopiero przy kilku procesach silnika na jedną misję. Dziś dodałby zależność
od trwałego połączenia asyncpg i ścieżkę, której nie da się przetestować na SQLite, bez żadnego
zysku. Punkt rozszerzenia jest jeden (`EventBus.publish`).

## Konsekwencje
- Workery jednej rundy kończą się przed kolejnym wybudzeniem plannera: prostszy stan dla małych
  modeli kosztem reakcji „w połowie rundy".
- SSE odpytuje bazę co sekundę na połączenie — wystarczające dla zespołu kilku analityków.
