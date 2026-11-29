# ADR-027: Pomiar powtarzalności golden huntów

Status: przyjęty · Data: 2026-11-29 · Rozszerza: harness `ogar eval` · Weryfikacja: patrz changelog

## Kontekst

Recenzja platformy: bez pomiaru powtarzalności nie da się ocenić kolejnych zmian. `ogar eval --repeat N`
już puszcza każdy hunt N razy i liczy odsetek zaliczeń oraz średnie tokeny. Nie mówi, czy werdykt,
technika ustalenia i liczba ustaleń są te same w kolejnych przebiegach. Zestaw wzorcowy opierał się
głównie na technikach, dla których jest playbook, więc nie rozróżniał „model wie, bo dostał
procedurę" od „model wie sam".

## Decyzja

### 1. Rozrzut liczy program i jest raportem, nie bramką

Przy agregacji przebiegów jednego huntu kod dopisuje:

- **sygnaturę werdyktów**: statusy hipotez posortowane i złączone `+` (dwa `supported` to
  `supported+supported`, nie to samo co jeden); brak hipotezy to `none`; słownik sygnatura → liczba
  przebiegów;
- **techniki ustaleń**: unikalne `technique_ids` z węzłów ustaleń w grafie (wielkie litery,
  posortowane), technika → w ilu przebiegach wystąpiła choć raz; tekst modelu się nie liczy;
- **liczbę ustaleń**: minimum i maksimum;
- **tokeny**: minimum i maksimum, które agregat już miał.

`ogar eval` drukuje z tego tabelę. Ekran Jakość ma te same kolumny; plik wyniku bez nowych pól
(starszy przebieg) dostaje werdykty i liczbę ustaleń wyliczone w przeglądarce ze zapisanych ocen,
a techniki pokazuje jako brak, bo stary plik ich nie ma.

Rozrzut nie zmienia kodu wyjścia. Oblewa nadal: niezaliczony przebieg, spadek odsetka zaliczeń
względem punktu odniesienia, brak huntu z punktu odniesienia w pełnym przebiegu, wzrost średnich
tokenów ponad 25%. Nowy punkt odniesienia zapisuje pola rozrzutu; stary plik bez nich nadal się
wczytuje (puste słowniki, minimum i maksimum ustaleń 0).

### 2. Znacznik `no-playbook` i hunt spoza biblioteki

Hunt dostaje znacznik `no-playbook`, gdy żadna technika, o którą pyta, nie ma playbooka w
`src/ogar/playbooks/library`. Łańcuch, który miesza technikę bez playbooka z technikami objętymi
playbookiem, znacznika nie dostaje: worker i tak dostanie playbook.

W zestawie syntetycznym (poza GOAD) dosiany jest ślad T1047: `whoami.exe`, którego rodzicem jest
`WmiPrvSE.exe`, na hoście `ws-02`, oraz hunt `host-wmi-lateral`. T1047 nie ma playbooka. Istniejące
hunty bez playbooka (beaconing T1071.001, tunel DNS T1071.004, luka SMB T1021.002, czyszczenie
logów T1070.001, a na GOAD ruch boczny przez WMI) dostają ten sam znacznik. Bruteforce SSH zostaje
bez znacznika, bo T1110.001 jest w playbooku password sprayingu.

## Alternatywy odrzucone

- **Oblewanie komendy, gdy werdykty się rozjeżdżają.** Przy N=5 i modelu 27B rozrzut jest wynikiem
  pomiaru, nie defektem progu. Próg bez danych z pilota byłby zgadywaniem.
- **Techniki z tekstu ustalenia.** Id techniki bywa błędne mimo poprawnej etykiety z zamkniętej
  listy (ADR-024); raport ma pokazać, co zostało zapisane w grafie, nie drugą interpretację.
- **Nowy playbook pod T1047.** Recenzja wstrzymała playbooki pisane pod techniki labu: poprawiłyby
  wynik pomiaru, którego mają być przedmiotem.
- **Hunt T1135 na GOAD.** Technika była odtwarzana, ale nie ma zapisanego hosta. Encji się nie zgaduje.

## Konsekwencje

- Porównanie „z playbookiem / bez" da się wybrać `--tag no-playbook` i `--tag hard`. Zestaw `hard`
  na GOAD zawiera jeden hunt bez playbooka (WMI) i trzy z playbookiem.
- Ślad T1047 w danych syntetycznych jest tylko w `lab/seed_host_events.py`. Pilot GOAD go nie ma;
  liczby z pilota dotyczą zestawu `hard`.
