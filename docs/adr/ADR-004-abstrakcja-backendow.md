# ADR-004: Abstrakcja backendów SIEM i dowodów sieciowych

Status: przyjęty (Etap 0) · Data: 2026-11-25

## Kontekst
Projektujemy pod Elastic, ale kiedyś mogą dojść inne SIEM-y. Arkime ma być dostępne wyłącznie
przez API viewera. Agenci piszą zapytania w natywnym języku backendu.

## Decyzja
- `SiemBackend` (`capabilities, discover, field_caps, validate, execute, list_rules, deep_link`)
  i `NetworkEvidenceBackend` (`capabilities, fields, sessions, unique, session_detail,
  payload_preview, export_pcap, deep_link`) jako `Protocol` w `backends/base.py`. Typy wymiany
  są neutralne (ECS jako schemat kanoniczny).
- `Capabilities` mówi reszcie systemu, co backend umie (języki, dry-run, CCS, odczyt reguł,
  deep linki); fragmenty promptów będą dobierane wg języków.
- Implementacje ładowane leniwie przez `backends/registry.py`. Kontrakt import-lintera zabrania
  importu `ogar.backends.elastic` skądkolwiek indziej; test `tests/arch` uruchamia go w pytest.
- `tests/contract/` to jeden zestaw testów parametryzowany backendem: in-memory zawsze,
  Elasticsearch z `-m integration`. Drugi SIEM (Etap 7) „działa", gdy przechodzi ten plik.
- Backend nie jest wołany bezpośrednio: zapytania idą przez `QueryService` (guard, ledger,
  evidence). Discovery woła `discover/field_caps/list_rules` wyłącznie ze wzorcami i oknem
  z zakresu operacji i zostawia wpis w ledgerze.
- Backend Elastic: okno czasowe jako `filter` w ciele żądania; limit wierszy doklejany przez
  program; transport z allowlistą (metoda, ścieżka) i blokadą traversal.

## Walidacja pól — świadome ograniczenie
Nie mamy pełnego parsera ES|QL. `guard/esql_inspect.py` to tokenizer, który wiarygodnie wyciąga
komendy i cele indeksów (na tym opiera się bezpieczeństwo: polityka i zakres), a pola —
heurystycznie. Dlatego o poprawności pól rozstrzyga dry-run w backendzie; heurystyka dodaje
podpowiedzi („did you mean…") i jest wiążąca tylko dla backendów bez dry-run. Nieznana
konstrukcja składniowa w komendzie źródłowej (podzapytanie, date-math) jest odrzucana, nie
zgadywana.

## Konsekwencje
- Backend in-memory rozumie tylko mały podzbiór ES|QL — wystarcza do testów guarda i kontraktu.
- EQL/KQL nie przechodzą inspekcji tekstu; ich cel indeksowy podaje wywołujący w `target`
  i to on podlega zakresowi. W Etapie 0 zaimplementowane są ES|QL i EQL.
- Minimalny klucz API nie ma uprawnienia `monitor`, więc wersja klastra bywa nieznana
  (`capabilities.version = None`) — to nie jest błąd.
