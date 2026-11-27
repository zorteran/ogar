# ADR-023: Werdykt na dwóch osiach i fakty, które wyjaśniają

Status: przyjęty · Data: 2026-11-27 · Rozszerza: ADR-016 (ocena ustaleń, propozycje faktów),
ADR-022 (kolejka alertów) · Weryfikacja: patrz changelog

## Kontekst

Werdykt hipotezy odpowiada na pytanie „czy przewidziana aktywność wystąpiła". Pilotaż pokazał, że
czytelnik rozumie „potwierdzona" jako „atak": pierwszy hunt na klonie GOAD oznaczył pracę
administratora przez WinRM jako potwierdzony ruch boczny, a kolejka alertów oceniła jako
„prawdziwy" alert wywoływany przez skrypt wbudowany w lab (`qwinsta` co kilka minut).

ADR-016 dał etykietę „znany kontekst" (ustalenie dotyka obiektu opisanego faktem) i ocenę
ustalenia przez analityka. Etykieta mówi jednak tylko „ten host jest znany", nie „to zachowanie
jest dla niego oczekiwane", więc nie może niczego rozstrzygać: zrzut LSASS ze stacji
administratora też dotyka znanego hosta.

Właściciel zostawił wybór mnie (2026-11-27: „Rób jak uważasz"); wybrałem wariant, w którym ocenę
„wyjaśniona" ustawia kod, ale wyłącznie z faktów zatwierdzonych przez człowieka i tylko w zakresie,
który człowiek w fakcie wskazał.

## Decyzja

### 1. Druga oś: ocena (`assessment`)

Status hipotezy (`supported` / `refuted` / `inconclusive`) zostaje bez zmian i nadal znaczy
„wystąpiło / nie wystąpiło / nie da się stwierdzić". Hipoteza potwierdzona dostaje dodatkowo ocenę,
liczoną przez program:

| Ocena | Kiedy |
|---|---|
| `malicious` | analityk ocenił któreś ustalenie hipotezy jako `confirmed` |
| `explained` | każde ustalenie hipotezy jest wyjaśnione: oceną analityka `benign` / `false_positive` albo faktem wyjaśniającym (pkt 2) |
| `unassessed` | w pozostałych przypadkach, w tym gdy wyjaśniona jest tylko część ustaleń |

Ocena jest wartością wyliczaną przy odczycie (raport, API, UI, kolejka), nie polem zapisywanym na
hipotezie: odwołanie faktu albo nowa ocena analityka od razu ją zmienia. Model językowy nie ma na
nią wpływu.

### 2. Fakt wyjaśniający

Fakt dostaje opcjonalną listę `explains_techniques` (identyfikatory ATT&CK sprawdzane z lokalnym
STIX). Fakt bez tej listy jest, jak dotąd, tylko kontekstem.

Ustalenie jest **wyjaśnione faktem**, gdy jednocześnie:

- fakt jest aktywny (zatwierdzony, nieodwołany, w terminie ważności) i pasuje do encji ustalenia —
  dopasowanie robi program, jak w ADR-013/016;
- ustalenie ma co najmniej jedną technikę i **każda** jego technika jest objęta listą faktu:
  identyczna albo jest podtechniką techniki z listy (`T1021` obejmuje `T1021.006`; odwrotnie nie).

Ustalenie bez technik nigdy nie jest wyjaśnione faktem. Stacja administratora z faktem
„wyjaśnia T1021.006" nie wyjaśnia więc zrzutu LSASS (T1003.001) ani ustalenia, które łączy WinRM
z czymkolwiek spoza listy. Program zapisuje przy ustaleniu, które fakty je wyjaśniają
(`explained_by`), obok dotychczasowego `context_facts`; przy odczycie liczą się tylko fakty nadal
aktywne.

### 3. Kolejka alertów: czwarty wynik

Werdykt grupy alertów: `true_positive`, gdy jakakolwiek potwierdzona hipoteza nie jest
`explained`; **`explained`**, gdy wszystkie potwierdzone hipotezy są `explained` (aktywność
prawdziwa i oczekiwana — „benign true positive"); reszta bez zmian. OGAR nadal niczego nie
zamyka w SIEM-ie.

### 4. Propozycje faktów z powtarzalności

Program (bez modelu) szuka w historii środowiska par *(encja, zestaw technik)*, które wracają w
potwierdzonych ustaleniach: co najmniej 3 ustalenia w co najmniej 2 różnych dniach, żadne nie
ocenione jako `confirmed`. Dla takiej pary składa **propozycję** faktu z wypełnionym
`explains_techniques`. Propozycja, jak każda (ADR-016), nie jest kontekstem i niczego nie
wyjaśnia, dopóki człowiek jej nie zatwierdzi. Uruchamiane po przebiegu kolejki alertów i z CLI.

Powtarzalność nie jest dowodem niewinności (beacon też jest powtarzalny) — dlatego to tylko
podpowiedź dla człowieka, z liczbami, na których się opiera.

## Alternatywy odrzucone

- **Ocenę ustawia model.** O tym, czy coś jest złośliwe, nie rozstrzyga model 27–35B (ADR-016).
- **Każdy fakt pasujący do encji wyjaśnia.** Robi z faktu kryjówkę: wystarczy działać ze znanej
  stacji.
- **Tylko analityk ustawia ocenę.** Bezpieczne, ale kolejka alertów nie odsiewa wtedy sama
  niczego, a właśnie to jest najczęstszy fałszywy alarm pilotażu.
- **Fakty z powtarzalności aktywne od razu.** Patrz wyżej: powtarzalność to nie niewinność.

## Konsekwencje

- Kto zatwierdza fakt z `explains_techniques`, decyduje o tym, co kolejka przestanie pokazywać jako
  „prawdziwe". Zatwierdzenie jest w audycie, a fakt ma autora i termin ważności.
- Atakujący, który wykonuje dokładnie technikę z listy z dokładnie wskazanego hosta, dostanie
  ocenę `explained`. Ustalenie nadal powstaje i jest w raporcie; ocena niczego nie wycisza.
- Wyjaśnienie zależy od technik, które model przypisał ustaleniu. Technika pominięta przez model
  może rozszerzyć wyjaśnienie; technika dodana — zawęzić. Lepiej nie wyjaśnić niż wyjaśnić błędnie:
  ustalenie bez technik nie jest wyjaśniane.
