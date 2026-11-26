# ADR-013: Źródła danych, zdalne klastry i wiedza o środowisku

Status: przyjęty · Data: 2026-11-26 · Zmienia: ADR-009 (część „Środowiska")

## Kontekst

Docelowe wdrożenie to centralny klaster Elastic, do którego jako *remote clusters* podpięte są
sondy sieciowe — każda z własnym Elasticiem (Zeek, Suricata, Arkime, czasem agenty). Analityk
chce huntować na klastrze centralnym, na wybranej sondzie i na wszystkich naraz, a wiedza o
środowisku (co to za host, kto za niego odpowiada, co jest dla niego normalne) ma się
kumulować między operacjami i dać się uzupełniać ręcznie („host xyz to skaner podatności").

ADR-009 zakładał: jedna instancja = jedno środowisko = jeden klaster, a pulę backendów odrzucał
jako ryzyko zapytania do złego klastra. To założenie nie pasuje do opisanego wdrożenia.

## Decyzja

### 1. Trzy poziomy

- **Źródło** (`sources.<nazwa>` w konfiguracji) — jedno połączenie: klaster Elastic albo
  OpenSearch z własnym adresem, kluczem read-only i CA; opcjonalnie Kibana i Arkime tego
  klastra. Dotychczasowe `siem:` / `network:` to źródło o nazwie `default`.
- **Zdalny klaster** — klaster widziany *przez* źródło mechanizmem cross-cluster search
  (`alias:indeks`). Nie ma własnego połączenia: zapytanie idzie do źródła, a ono rozsyła je
  dalej. To podstawowa droga do sond.
- **Środowisko** (`environments.<nazwa>`) — nazwany zestaw źródeł. Operacja należy do jednego
  środowiska; jej zakres wymienia cele jako wzorce indeksów per źródło, w tym `alias:wzorzec`.

Jedno zapytanie trafia do jednego źródła. Łączenie wyników między sondami robi Elastic (CCS),
nie OGAR; OGAR nie skleja wyników z kilku połączeń, bo agregacji nie da się uczciwie scalić po
fakcie. Ryzyko z ADR-009 zamyka kod: źródło jest częścią zakresu operacji, guard sprawdza cel
względem wzorców *tego* źródła, a ledger zapisuje źródło przy każdym zapytaniu.

### 2. Zdalne klastry jako sondy

- Discovery odczytuje listę zdalnych klastrów źródła (alias, czy połączony, `skip_unavailable`)
  i zapisuje je w grafie środowiska. Każdy dataset wie, na których klastrach leży; zdalny
  klaster z danymi Zeek/Suricata daje węzeł sondy (nazwa z `observer.name`, a gdy jej brak — z
  aliasu) z atrybutami widoczności domyślnie `unknown`.
- **Wynik częściowy to nie wynik.** Przy CCS klaster, który nie odpowiedział, jest domyślnie
  pomijany po cichu. OGAR żąda metadanych CCS przy każdym zapytaniu i zapisuje w ledgerze,
  które klastry nie odpowiedziały w pełni. Skutki, egzekwowane kodem:
  - worker widzi w wyniku linię `INCOMPLETE` z nazwami klastrów;
  - hipoteza, której zapytania mają niepełne odpowiedzi, nie może zostać `refuted`: kończy jako
    `inconclusive` z luką `sensor_visibility` wskazującą klaster (przedłużenie ADR-011).
- Narzędzia workera przyjmują opcjonalnie listę klastrów, żeby zawęzić zapytanie do jednej
  sondy; domyślnie pytają o wszystkie cele z zakresu.

### 3. Wiedza o środowisku

Trwała, na poziomie środowiska (nie operacji), w dwóch tabelach pierwszej klasy:

- **`asset`** — zasób (host, adres IP, podsieć, konto, usługa) z nazwami, adresami, systemem,
  czasem pierwszej i ostatniej obserwacji oraz tym, które źródło/klaster/dataset go widziały.
  Budowany automatycznie przez discovery; uzupełniany importem.
- **`asset_fact`** — stwierdzenie człowieka o zasobie: podmiot (host, IP, CIDR, konto), rola ze
  słownika (`vulnerability_scanner`, `printer`, `domain_controller`, `proxy`… albo `other`),
  treść, autor, czas, opcjonalny termin ważności. Faktów się nie edytuje: można je odwołać
  (kto, kiedy), a każda zmiana ma wiersz w audycie.

Jak z tej wiedzy korzystają agenci:

- dopasowanie robi program (nazwa hosta po normalizacji, IP dokładnie albo przez CIDR), nie LLM;
- wynik narzędzia dostaje sekcję `KNOWN ASSETS` z faktami o adresach i hostach, które w nim
  wystąpiły, z autorem i datą, oznaczoną jako informacja od analityka do zweryfikowania z danymi;
- intake i planner dostają fakty o zasobach wymienionych w zleceniu;
- ustalenie zapisuje identyfikatory faktów pasujących do jego encji; raport je pokazuje.

**Fakt jest kontekstem, nie wyłączeniem.** „To skaner podatności" tłumaczy skanowanie, ale nie
kasuje ustalenia i niczego nie filtruje z zapytań — fałszywy albo nieaktualny fakt byłby gotową
kryjówką. Decyzję o wadze podejmuje analityk, widząc ustalenie razem z faktem i jego autorem.

## Alternatywy odrzucone

- **Fan-out OGAR-a do każdej sondy osobnym połączeniem i scalanie wyników.** N kluczy, N
  certyfikatów, a `STATS` z N klastrów nie sumuje się poprawnie (percentyle, liczności). CCS
  robi to po stronie Elastica.
- **Fakty jako filtr w zapytaniach** („pomiń znane skanery"). Patrz wyżej: kryjówka.
- **Wiedza w grafie operacji.** Znika z operacją; każda kolejna zaczynałaby od zera.
- **Osobna instancja OGAR na każde środowisko** (ADR-009). Zostaje możliwa, ale nie jest już
  jedyną drogą.

## Konsekwencje

- Klucz API źródła centralnego potrzebuje uprawnień do zdalnych indeksów (model API key albo
  certyfikaty z tak samo nazwanymi rolami po stronie sondy). Nadal wyłącznie odczyt.
- Arkime jest per sonda. Wybór instancji Arkime po klastrze, z którego pochodzi przepływ, jest
  częścią etapu ze źródłami; do tego czasu działa Arkime źródła podstawowego.
- Karty pól (ADR-012) i pokrycie hostów (ADR-011) liczone są łącznie dla wszystkich klastrów
  w zakresie; rozbicie per klaster jest w danych discovery, nie w prompcie.
- Kolejność wdrożenia: (a) zdalne klastry na jednym źródle i wiedza o środowisku, (b) wiele
  źródeł i środowisk w jednej instancji. Stan weryfikacji każdego kroku — w changelogu.
