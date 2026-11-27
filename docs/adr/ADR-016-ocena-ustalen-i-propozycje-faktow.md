# ADR-016: Ocena ustaleń przez analityka i propozycje faktów

Status: przyjęty · Data: 2026-11-27 · Rozszerza: ADR-013 (wiedza o środowisku) · Weryfikacja: patrz changelog

## Kontekst

Baza wiedzy z ADR-013 działa w jedną stronę: analityk wpisuje fakt, agenci dostają go jako
kontekst. Brakuje drogi powrotnej. Przykład z regresji golden huntów: model uznał cykliczny skrypt
inwentaryzacyjny (`inventory.ps1`, zadanie zaplanowane na wszystkich stacjach) za persystencję.
Analityk wie, że to fałszywy alarm, ale:

- nie ma gdzie tego zapisać — ustalenie nie ma oceny;
- nawet gdyby zapisał fakt, nie ma podmiotu „proces" ani „domena" — fakty opisują hosty, adresy
  i konta, a ten przypadek dotyczy programu;
- cykliczny hunt zgłosi to samo ustalenie jutro jako nowe.

## Decyzja

### 1. Ocena ustalenia (`finding_review`)

Analityk ocenia ustalenie: `confirmed`, `false_positive` albo `benign` (prawdziwe zdarzenie,
oczekiwane w tym środowisku), z uzasadnieniem. Tabela pierwszej klasy, tylko dopisywana; obowiązuje
ostatnia ocena, a każda ma autora, czas i wiersz w audycie. Ocena jest przypisana do **tożsamości
ustalenia niezależnej od sformułowania** (`finding_match_key`: techniki + encje), w obrębie
środowiska — nie do węzła jednej misji.

Skutki, liczone przez program:

- raport i UI pokazują ocenę przy ustaleniu;
- cykliczny hunt i ponowne uruchomienie misji rozpoznają ustalenie ocenione wcześniej i pokazują je
  jako „znane: fałszywy alarm / oczekiwane (kto, kiedy, dlaczego)", osobno od nowych.

**Ocena niczego nie wycisza.** Ustalenie ocenione jako fałszywy alarm nadal powstaje i nadal jest
w raporcie — z etykietą. Powód ten sam co przy faktach (ADR-013): wyciszenie po tożsamości
ustalenia byłoby kryjówką dla kogoś, kto zachowuje się jak znany fałszywy alarm.

### 2. Nowe podmioty faktów: `process` i `domain`

- `process` — nazwa pliku wykonywalnego albo skryptu (`inventory.ps1`), dopasowanie dokładne po
  nazwie bez ścieżki, bez rozróżniania wielkości liter; w wynikach narzędzi szukane w polach
  procesu i w wierszu poleceń jako całe słowo.
- `domain` — nazwa domenowa; dopasowanie dokładne albo jako sufiks po granicy etykiety
  (`example.test` pasuje do `cdn.example.test`, nie do `badexample.test`).

Dopasowanie nadal robi program, nie LLM.

### 3. Propozycje faktów

Fakt może mieć stan `proposed`. Źródła:

- **z oceny** — przy ocenie `false_positive`/`benign` UI i CLI podsuwają fakt wypełniony z encji
  ustalenia i uzasadnienia; analityk go zatwierdza albo pomija;
- **od agenta** — na zamknięciu misji program wybiera kandydatów (encje powtarzające się w
  obserwacjach hipotez odrzuconych), a model formułuje stwierdzenie i oczekiwane zachowanie.

Fakt `proposed` **nie jest kontekstem**: nie trafia do `KNOWN ASSETS`, nie wpływa na werdykty, nie
jest przypinany do ustaleń. Staje się faktem dopiero po akceptacji człowieka (autor = akceptujący,
`proposed_by` zostaje). Odrzucenie zostaje w bazie z autorem. Agent nie może więc sam sobie
wytłumaczyć własnego ustalenia.

## Alternatywy odrzucone

- **Wyciszanie ustaleń ocenionych jako fałszywy alarm.** Patrz wyżej.
- **Fakty agenta aktywne od razu, z niższą wagą.** Model 27–35B nie odróżnia wag w kontekście;
  a pętla „agent zapisuje wyjaśnienie → agent czyta wyjaśnienie" nie ma w sobie człowieka.
- **Ocena jako pole na węźle ustalenia.** Znika z misją i nie przenosi się na kolejne przebiegi.
- **Baseline „co normalne" liczony per zasób.** Wartościowy, ale to osobny mechanizm
  (deterministyczne profile ruchu); tu zostaje pole „oczekiwane zachowanie" opisane słowami.

## Konsekwencje

- Tożsamość ustalenia zależy od encji, które zapisał model; dwa przebiegi z różnym zestawem encji
  to dwa różne ustalenia i ocena się nie przeniesie. Lepiej nie rozpoznać niż rozpoznać błędnie.
- Golden hunty dostają przypadki z faktem (`knowledge`): ten sam scenariusz bez faktu i z faktem.

## Uzupełnienie 2026-11-27: etykieta „znany kontekst" przy werdykcie

Eksperyment parowany (ta sama hipoteza z faktem i bez, po 3 przebiegi) pokazał, że fakt dociera do
modelu i jest cytowany, ale werdykt hipotezy się nie zmienia: „potwierdzona" znaczy „przewidziana
aktywność wystąpiła", nie „jest złośliwa". Decyzja właściciela: **tak zostaje** — o tym, czy
aktywność zgodna z faktem jest niewinna, nie rozstrzyga model.

Żeby raport nie wprowadzał w błąd, przy werdykcie „potwierdzona" program dopisuje etykietę
**znany kontekst**, gdy ustalenia hipotezy mają przypięte aktywne fakty: które fakty (podmiot,
treść, autor, data) i czy dotyczy to każdego ustalenia, czy części. Etykietę liczy kod z tego, co
sam przypiął do ustaleń (`hypothesis_fact_context`); mówi „te ustalenia obejmują obiekty opisane
faktami", nie „wyjaśnione". Jest w raporcie i na karcie hipotezy w UI. Fakt odwołany etykiety nie
daje.
