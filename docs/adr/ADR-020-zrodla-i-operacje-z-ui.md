# ADR-020: Źródła i operacje definiowane w UI

Status: przyjęty · Data: 2026-11-27 · Decyzja właściciela: „brakuje mi opcji, by wyklikać operacje;
nie widzę, gdzie definiować źródła; źródła też się zmieniają (adres, klucz, rosną)" · Zmienia:
ADR-013 (źródła tylko w pliku), zasadę „klauzula na każdym ekranie"

## Kontekst

Zakres operacji jest granicą bezpieczeństwa: guard przepuszcza tylko to, co w nim jest. To
słuszne i zostaje. Błędem było zrównanie **granicy** ze **sposobem jej definiowania** — obie
rzeczy istniały wyłącznie jako plik YAML i polecenia CLI. Skutek: w interfejsie nie było widać,
skąd OGAR bierze dane, zmiana adresu albo rotacja klucza wymagały edycji pliku i restartu,
a operacja miała sztywne daty i po tygodniu trzeba było zakładać nową.

## Decyzja

### Źródła

- Źródło można zdefiniować w UI; trafia do tabeli `source`. Źródła z pliku konfiguracyjnego
  zostają (pierwsze uruchomienie, wdrożenia automatyczne) i są w UI tylko do odczytu, z opisem
  „z pliku". Nazwa z pliku nie może zostać przesłonięta źródłem z bazy.
- **Sekrety szyfrowane** (Fernet): klucz API i hasło Arkime są w bazie wyłącznie jako
  szyfrogram. Klucz szyfrujący pochodzi z `OGAR_SECRET_KEY` albo z pliku `secrets.key_path`
  (tworzony z uprawnieniami 0600 przy pierwszym użyciu) i nigdy nie trafia do bazy. API nie
  zwraca sekretu w żadnej odpowiedzi — tylko informację, czy jest zapisany.
- **Źródło się zmienia:** adres, CA, Kibana, Arkime, środowisko i klucz są edytowalne. Puste pole
  klucza przy edycji znaczy „zostaw zapisany"; podanie nowego to rotacja. Każda zmiana zwiększa
  wersję źródła i ma wiersz w audycie z listą zmienionych pól (dla klucza: sam fakt rotacji).
- **Bez restartu:** po zapisie połączenia są budowane od nowa; trwające zapytania kończą się na
  starym połączeniu. Źródła z bazy są nakładane na konfigurację jako zwykłe `SourceConfig`,
  więc guard, zakres i reszta kodu nie rozróżniają, skąd źródło pochodzi.
- **Sprawdzenie połączenia** przed zapisem i na żądanie: co to za klaster, jakie języki zapytań,
  zdalne klastry, jakie zestawy danych widzi klucz i jakie wzorce zakresu z tego wynikają.
  Wyłącznie odczyt — przez ten sam backend i tę samą allowlistę (metoda, ścieżka) co zapytania.
- **Źródło rośnie:** nowe indeksy i zdalne klastry pokazuje ponowne sprawdzenie; zakres operacji
  rozszerza lead (niżej).

### Operacje

- Operację tworzy się w UI: nazwa → dane wybierane **z tego, co źródło faktycznie ma**
  (zaznaczanie zaproponowanych wzorców; ręczne wzorce jako tryb zaawansowany) → okno czasu →
  dozwolone akcje zapisu → podsumowanie. Powstaje ten sam obiekt `Scope`, który egzekwuje guard.
- **Okno ruchome** (`window_days`): operacja obejmuje zawsze ostatnie N dni, liczone przez
  program przy każdym użyciu. Sztywne daty zostają jako druga możliwość.
- **Zmiana zakresu** to czynność leada, wymaga uzasadnienia i zostawia w audycie, co dodano,
  a co usunięto (pełny stan sprzed zmiany jest w wierszu). Limity ustawione przy tworzeniu
  zostają. „Zakres jako kod" znaczy teraz: zakres jest danymi, które zmienia się jawnie i ze
  śladem — nie: zakres jest plikiem.
- CLI (`ogar operation create`) działa jak dotąd.

### Klauzule

Oznaczenia klauzul (baner, znaczki) są domyślnie wyłączone w interfejsie
(`ui.classification_marks: false`). Pole `classification` zostaje w danych z wartością domyślną
i w audycie; instancja, która ich potrzebuje, włącza je jednym ustawieniem.

## Alternatywy odrzucone

- **Tylko edytor pliku YAML w UI.** Nadal wymaga znajomości składni i restartu.
- **Sekrety w bazie jawnym tekstem albo zakodowane.** Kopia bazy byłaby kompletem kluczy.
- **Zakres bez granic dla „szybkiej" operacji.** Szybka operacja to wciąż jawny zakres —
  wszystko, co zaproponowało sprawdzenie źródeł, ostatnie 7 dni, bez akcji zapisu.
- **Automatyczne rozszerzanie zakresu, gdy źródło urośnie.** Granica, która poszerza się sama,
  przestaje być granicą; OGAR pokazuje różnicę, człowiek ją akceptuje.

## Konsekwencje

- Klucz szyfrujący trzeba kopiować osobno od bazy; bez niego zapisane sekrety są nieczytelne
  (źródło wtedy nie ładuje się, a instancja startuje dalej z ostrzeżeniem).
- Przeładowanie połączeń jest per proces: przy kilku replikach API pozostałe zobaczą zmianę
  po własnym restarcie.
- Certyfikat CA źródła z bazy jest zapisywany do `secrets.run_dir` (dane publiczne), bo
  backendy przyjmują ścieżkę do pliku.
- Okno ruchome sprawia, że ten sam hunt uruchomiony jutro pyta o inne dane — raport zawsze
  podaje faktyczne okno zapytań.
