# ADR-016: Ocena ustaleń przez analityka i propozycje faktów
Status: przyjęty · Data: 2026-11-27 · Rozszerza: ADR-013

## Decyzja
### 1. Ocena ustalenia (`finding_review`)
Analityk ocenia ustalenie: `confirmed`, `false_positive` albo `benign` (prawdziwe zdarzenie, oczekiwane w tym środowisku), z uzasadnieniem. Tabela pierwszej klasy, tylko dopisywana; obowiązuje ostatnia ocena, a każda ma autora, czas i wiersz w audycie. Ocena jest przypisana do tożsamości ustalenia niezależnej od sformułowania (`finding_match_key`: techniki + encje), w obrębie środowiska — nie do węzła jednej misji.
Skutki, liczone przez program: raport i UI pokazują ocenę przy ustaleniu; cykliczny hunt i ponowne uruchomienie misji rozpoznają ustalenie ocenione wcześniej i pokazują je jako „znane: fałszywy alarm / oczekiwane (kto, kiedy, dlaczego)", osobno od nowych.
Ocena niczego nie wycisza. Ustalenie ocenione jako fałszywy alarm nadal powstaje i nadal jest w raporcie — z etykietą. Wyciszenie po tożsamości ustalenia byłoby kryjówką dla kogoś, kto zachowuje się jak znany fałszywy alarm.
### 2. Nowe podmioty faktów: `process` i `domain`
`process` — nazwa pliku wykonywalnego albo skryptu, dopasowanie dokładne po nazwie bez ścieżki, bez rozróżniania wielkości liter; w wynikach narzędzi szukane jako całe słowo. `domain` — dopasowanie dokładne albo jako sufiks po granicy etykiety. Dopasowanie robi program, nie LLM.
### 3. Propozycje faktów
Fakt może mieć stan `proposed`. Źródła: z oceny (przy `false_positive`/`benign` UI i CLI podsuwają fakt wypełniony z encji ustalenia i uzasadnienia; analityk zatwierdza albo pomija) oraz od agenta (na zamknięciu misji program wybiera kandydatów — encje powtarzające się w obserwacjach hipotez odrzuconych — a model formułuje stwierdzenie i oczekiwane zachowanie).
Fakt `proposed` nie jest kontekstem: nie trafia do `KNOWN ASSETS`, nie wpływa na werdykty, nie jest przypinany do ustaleń. Staje się faktem dopiero po akceptacji człowieka (autor = akceptujący, `proposed_by` zostaje). Odrzucenie zostaje w bazie z autorem. Agent nie może sam sobie wytłumaczyć własnego ustalenia.
## Konsekwencje
Tożsamość ustalenia zależy od encji, które zapisał model; dwa przebiegi z różnym zestawem encji to dwa różne ustalenia i ocena się nie przeniesie. Lepiej nie rozpoznać niż rozpoznać błędnie. Golden hunty dostają przypadki z faktem (`knowledge`): ten sam scenariusz bez faktu i z faktem.
