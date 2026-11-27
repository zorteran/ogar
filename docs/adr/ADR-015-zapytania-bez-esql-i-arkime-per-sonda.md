# ADR-015: Zapytania bez ES|QL na zdalnych klastrach i Arkime per sonda

Status: przyjęty · Data: 2026-11-27 · Rozszerza: ADR-012, ADR-013 · Weryfikacja: patrz changelog

## Kontekst

ADR-013 zrobił ze zdalnych klastrów (CCS) podstawową drogę do sond. Dwie rzeczy zostały otwarte:

1. **ES|QL przez CCS zależy od licencji.** Pomiar na ES 9.3: klaster pytający na licencji Basic
   odrzuca `FROM alias:indeks` („A valid Enterprise license is required…"); na trialu działa.
   Poziomu Platinum nie dało się zmierzyć. Discovery wykrywa blokadę (`esql: blocked`), ale wtedy
   wszystkie narzędzia workera — każde budowało ES|QL — były na takiej sondzie bezużyteczne.
   Zwykłe wyszukiwanie (`_search`) przez CCS działa na każdej licencji.
2. **Arkime jest per sonda**, a OGAR znał jedno Arkime na źródło. Pivot z przepływu widzianego na
   sondzie B trafiał do Arkime źródła głównego; brak sesji tam niczego nie dowodzi, a wyglądał jak
   dowód.

## Decyzja

### 1. Drugi język zapytań: koperta `dsl`, budowana wyłącznie przez program

- Narzędzia workera opisują zapytanie strukturą (`EventQuery`: dataset, filtry, grupa OR,
  `group_by`, `show`, sortowanie, limit). Z tej samej struktury powstaje ES|QL albo **koperta
  wyszukiwania** — JSON z ciałem `_search` i opisem sortowania kubełków.
- **Model nigdy nie pisze DSL.** Query DSL ma zbyt wiele dróg do tego samego i kilka groźnych
  (skrypty, pola runtime, `terms` lookup do innego indeksu). Narzędzie `esql_query` na sondzie bez
  ES|QL zwraca błąd wskazujący narzędzia strukturalne.
- **Guard i tak sprawdza kopertę** (`guard/dsl_inspect.py`) allowlistą klucz po kluczu: klauzule
  `bool`, `term`, `terms`, `range`, `wildcard`, `exists`, `match_all`; agregacje `composite`
  (źródła `terms`) oraz `min`/`max`; `_source: false`, `fields`, `sort`, `size`. Wszystko inne to
  `rejected_denylist`. Budowniczy nie jest granicą bezpieczeństwa — jest nią guard.
- Cele (`alias:indeks`) idą parametrem żądania, nie w treści; zakres operacji, okno czasu
  (doklejane przez backend, nie przez autora), budżet, ledger i evidence — jak dla ES|QL.
- **Nieznane pole odrzuca guard, nie backend.** Wyszukiwanie po niezmapowanym polu nie zwraca
  błędu, tylko zero trafień — czyli fałszywe „nie ma zdarzeń". Koperta jest JSON-em, więc lista
  pól jest dokładna i porównanie z `field_caps` rozstrzyga.
- Grupowanie liczy agregacja `composite` stronicowana do wyczerpania (albo do limitu wierszy
  analityki — wtedy wynik jest oznaczony jako obcięty), a sortowanie po liczności robi program.
  `terms` z `order: asc` daje przy wielu shardach i klastrach liczności bez gwarancji; stacking
  „najrzadszych" na przybliżonych licznościach byłby ozdobą, nie analizą.

### 2. Wybór drogi

Dla każdego wywołania narzędzia decyduje program:

- `sources.<nazwa>.siem.elastic.remote_query`: `auto` (domyślnie), `esql`, `search`;
- w `auto`: koperta, gdy którykolwiek docelowy zdalny klaster ma w grafie środowiska
  `esql: blocked`; w pozostałych przypadkach ES|QL;
- gdy ES|QL mimo to wróci z odmową licencyjną (nieaktualne discovery), narzędzie ponawia zapytanie
  kopertą; oba wiersze zostają w ledgerze.

Jedno wywołanie = jedna droga dla wszystkich celów; wyniki z dwóch dróg nie są sklejane.

### 3. Arkime per sonda

- `sources.<nazwa>.network.sensors.<alias>` — dodatkowe instancje Arkime przypisane do zdalnych
  klastrów źródła. Arkime źródła (dotychczasowe `network.arkime`) obsługuje dane lokalne.
- Pivot po Community ID odczytuje z trafień SIEM, **z którego klastra pochodzi przepływ**
  (`_index`), i pyta Arkime tego klastra. Przepływ widziany na kilku sondach = osobne zapytanie
  do każdej, osobny wiersz w ledgerze.
- Klaster bez przypisanego Arkime: wynik mówi wprost „brak Arkime dla sondy X" i nie odpytuje
  innej instancji. Brak sesji w cudzym PCAP nie jest obserwacją.

## Alternatywy odrzucone

- **LLM pisze Query DSL**, guard filtruje. Większa powierzchnia, gorsza trafność modeli 27–35B w
  zagnieżdżonym JSON-ie, a zysk żaden: wszystkie potrzebne kształty są strukturalne.
- **EQL jako droga zapasowa.** Działa przez CCS, ale nie agreguje — stacking i statystyki
  wymagałyby pobierania surowych zdarzeń.
- **Bezpośrednie połączenie z każdą sondą** (każda jako osobne źródło). Zostaje możliwe
  (ADR-013), ale przy kilkudziesięciu sondach to kilkadziesiąt kluczy i certyfikatów.
- **Agregacja `terms` + `multi_terms`.** Jedno żądanie zamiast kilku, ale liczności przybliżone.

## Konsekwencje

- Koperta nie ma odpowiednika `EVAL`, wyrażeń ani dowolnego `WHERE`: narzędzia, które przyjmują
  tekstowy warunek ES|QL, w trybie koperty go odrzucają z komunikatem.
- Pola wyłącznie tekstowe (`text`, bez podpola `keyword`) są w kopercie odrzucane dla wszystkich
  operatorów tekstowych: `term` porównuje tokeny, a nie zapisany napis, więc po cichu nie znalazłby
  niczego. ES|QL takie porównanie wykonuje; to jedyna świadoma różnica zakresu.
- **Pola wielowartościowe** (uzupełnienie 2026-11-27, zmierzone na ES 9.3). Grupowanie działa
  w obu językach tak samo: wiersz trafia do grupy każdej swojej wartości. Inaczej było z filtrami:
  operatory ES|QL (`==`, `!=`, `IN`, `LIKE`, `<`, `CIDR_MATCH`) dla pola z kilkoma wartościami dają
  `null`, więc `WHERE` po cichu pomijał takie dokumenty — w danych labu `event.type ==
  "connection"` zwracało 480 z 1831 zdarzeń. Search API dopasowuje, gdy pasuje **którakolwiek**
  wartość. Renderer ES|QL używa teraz form o tym samym znaczeniu: równość to `MATCH(pole,
  wartość)` (zapytanie termowe, nadal wykonywane w indeksie), zakresy to `MV_MAX`/`MV_MIN`, a
  `LIKE` działa na `MV_CONCAT`. Koszt: zakresy i `LIKE` nie są spychane do indeksu. Wymaga
  funkcji `MATCH` (ES 8.18+/9.x). Pola analizowane (`text`) zostają przy `==`.
  Ręcznie pisany ES|QL (`esql_query`) ma stare znaczenie operatorów; prompt o tym uprzedza.
- Stronicowanie `composite` to kilka żądań HTTP na jeden wiersz ledgera.
- Te same zapytania w obu językach muszą dawać te same wiersze — pilnuje tego test parytetu na
  prawdziwym Elasticsearchu (`tests/integration/test_dsl_parity.py`).
- **OpenSearch używa tej samej koperty** (uzupełnienie 2026-11-27, zmierzone na OpenSearch 2.19.1).
  Wykonanie koperty jest we wspólnym module `backends/search_envelope.py`; backend OpenSearch
  deklaruje `QueryLanguage.DSL` obok PPL, a `EventService.uses_search` wybiera kopertę zawsze,
  gdy backend nie ma ES|QL, ale ma kopertę (w tym dla celów lokalnych). Guard i builder bez zmian;
  allowlista transportu OpenSearch już zawierała `POST /<cel>/_search`. Test parytetu
  `tests/integration/test_dsl_parity_opensearch.py` porównuje ~70 przypadków koperty na OpenSearch
  i Elasticsearch: wiersze równe, `KNOWN_DIFFERENCES` puste. Jedna różnica silnika jest
  obsłużona w backendzie: `composite` OpenSearch liczy dokument raz na *wystąpienie* wartości dla
  pól liczbowych, logicznych i dat (`sizes: [7, 7, 300]` → 2 trafienia w kubełku 7; Elasticsearch
  liczy 1), więc dla kluczy nie-tekstowych backend poprawia liczności jednym zapytaniem `filters`
  na stronę. Nie ma statusu per klaster (OpenSearch go nie zwraca), a wolnego PPL nie ma w
  narzędziach workera.
