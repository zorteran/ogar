# ADR-012: Karty pól datasetu i zapytania strukturalne

Status: przyjęty (po Etapie 7) · Data: 2026-11-26 · Weryfikacja: patrz changelog

## Kontekst

Na labie (Qwen 3.5 27B, operacja `eval-3`, 1572 zapytania) walidacja odrzuciła 21% zapytań.
Podpowiedzi naprawcze doklejane do odrzucenia (`guard/hints.py`) nie zmieniły tego odsetka.
Rozkład 325 odrzuceń z ledgera:

| Przyczyna | Liczba | Udział |
|---|---|---|
| zgadnięta nazwa pola (`process.image`, `event_id`, `protocol`, `duration`…) | 187 | 58% |
| zapytanie zbudowane przez **nasz** `find_fields` (pola typu `flattened`, nazwy z `*`) | 45 | 14% |
| backslash we wzorcu `LIKE` | 25 | 8% |
| składnia, złe nazwy funkcji, literał IP/CIDR, `keyword == liczba`, inne | 68 | 20% |

Źródło problemu: worker nigdy nie widział, jakie pola dataset *faktycznie* ma. `field_caps` dla
`filebeat-*` zwraca ok. 8000 zmapowanych nazw, z których w danym datasecie wypełnionych jest
kilkadziesiąt, a prompt kazał sięgać po `find_fields` dopiero po odrzuceniu.

## Decyzja

**1. Karta pól datasetu (discovery).** Discovery pobiera próbkę do 200 najnowszych dokumentów
każdego datasetu (max 40 datasetów, największe najpierw), spłaszcza `_source` do nazw
kropkowanych i zostawia te, które są w `field_caps`. Wynik (max 150 nazw) trafia do
`DataSource.fields` w grafie środowiska. Surowe dokumenty próbki nie są nigdzie zapisywane ani
zwracane — zostają same nazwy. Pusta lista znaczy „nie wiadomo", nie „brak pól".

**2. Karta w prompcie workera.** Dla datasetów hipotezy (max 4) worker dostaje sekcję
`FIELDS WITH DATA`: do 60 nazw na dataset, bez pól technicznych (`agent.*`, `ecs.*`, `log.*`…),
z typem tylko tam, gdzie nie jest tekstowy. Prompt każe używać wyłącznie tych nazw.

**3. Narzędzie `find_events` zamiast `stack_values`.** Worker podaje dataset, filtry
(`pole`, `op`, `wartości`), `group_by` i `show`; ES|QL buduje program
(`analytics/query_builder.py`). Budowniczy zna typ pola z `field_caps`, więc sam dobiera literał
(`event.code == "1"`, `CIDR_MATCH` dla CIDR, escapowanie `LIKE`, `ne` bezpieczne dla nulli).
Nieznane pole kończy się błędem narzędzia z podpowiedzią **z pól wypełnionych w tym datasecie**
— zanim cokolwiek trafi do backendu. `esql_query` zostaje dla przypadków, których szablon nie
pokrywa. Liczba narzędzi na profil się nie zmienia.

**4. `find_fields` bez zapytania.** Gdy karta istnieje, odpowiedź pochodzi z niej (pola z danymi
i liczba pustych). Zapasowe zapytanie zliczające pomija typy, których ES|QL nie agreguje.

**5. Uczciwość pustego wyniku.** Jeśli filtr albo `group_by` w `find_events` używa pola, którego
nie było w próbce, wynik dostaje dopisek, że pusta odpowiedź nie dowodzi braku zdarzeń. To
przedłużenie zasady 4 i 10: brak danych w polu to luka, nie zaprzeczenie.

## Alternatywy odrzucone

- **Automatyczna poprawka zapytania w guardzie** (podmiana `process.image` → `process.executable`,
  dublowanie backslashy). Zmienia sens zapytania bez wiedzy autora, a ledger przestaje
  odpowiadać temu, co agent chciał wykonać.
- **Enum nazw pól w JSON Schema narzędzia.** Tysiące wartości; modele 27–35B gubią się w takim
  schemacie, a lista zależy od datasetu.
- **Zliczanie wypełnienia wszystkich pól zapytaniami `COUNT(f)`.** Kilkaset zapytań na dataset;
  próbka dokumentów daje to samo jednym wywołaniem.

## Konsekwencje

- Karta opiera się na próbce: rzadkie pole może się w niej nie znaleźć. Dlatego nieobecność na
  karcie nie blokuje zapytania, tylko dodaje ostrzeżenie.
- Po zmianie danych trzeba ponownie uruchomić `ogar discover`, inaczej karta jest nieaktualna.
- Błąd budowniczego nie zostawia wiersza w ledgerze (nic nie poszło do backendu). Odsetek
  odrzuceń w evalu mierzy więc tylko zapytania faktycznie wysłane; błędy narzędzi widać w
  krokach agenta (`agent_step`).
- Budowniczy generuje ES|QL. Odpowiednik PPL dla OpenSearch to osobna praca (kierunek 6).
