# ADR-009: Drugi backend SIEM i środowiska

Status: przyjęty (Etap 7) · Data: 2026-11-25

## Drugi backend: OpenSearch (PPL)
Dowodem na abstrakcję z ADR-004 jest backend o **innym języku zapytań**. `backends/opensearch/`
implementuje `SiemBackend` na PPL; testy kontraktowe (`tests/contract/test_siem_contract.py`)
są sparametryzowane dialektem i przechodzą na prawdziwym Elasticsearch 9.3 i OpenSearch 2.19.

Co okazało się zależne od języka (czyli realny koszt kolejnego SIEM-a):
1. inspektor guarda — cele indeksów i allowlista komend (`guard/ppl_inspect.py`, ~80 linii);
2. sposób narzucenia okna czasowego i limitu wierszy (PPL nie ma `filter` w żądaniu: program
   wstawia `where` zaraz po klauzuli `source` i dokleja `head`);
3. fragment promptu z opisem języka (`prompts/backends/opensearch_ppl.md`);
4. zapytania w narzędziach analitycznych workera — dziś pisane w ES|QL. To jedyna część,
   której PoC **nie** przenosi: przy drugim SIEM-ie na produkcji prymitywy muszą dostać
   budowniczych zapytań per język.

Wspólny read-only transport HTTP przeniesiono do `backends/http.py`.

## Środowiska
Jedna instancja OGAR = jedno środowisko (`environment` w konfiguracji: SIEM, sondy, LLM).
Operacja zapamiętuje środowisko, w którym powstała; guard odrzuca zapytanie, gdy operacja
należy do innego środowiska niż instancja. Wiele środowisk = wiele profili konfiguracji
(`OGAR_CONFIG`), wspólna lub osobna baza. Odrzucono pulę backendów w jednym procesie: więcej
ruchomych części i ryzyko zapytania do niewłaściwego klastra.

## RBAC
Tokeny API (w bazie tylko SHA-256) z rolą `viewer < analyst < lead < admin`. Odczyt — viewer;
misje, notatki, tropy, czat — analyst; zatwierdzanie akcji — lead. `api.auth: none` jest
dozwolone wyłącznie przy nasłuchu na pętli zwrotnej (`ogar serve` odmawia inaczej).
