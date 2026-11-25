# ADR-010: Pamięć huntów, hunty cykliczne, MCP

Status: przyjęty (Etap 7) · Data: 2026-11-25

- **Pamięć huntów** (`hunt_memory`): po zamknięciu misji zapisujemy werdykty hipotez z
  uzasadnieniem, produktywne zapytania i luki. Przywołanie: podobieństwo embeddingów, gdy
  skonfigurowano `llm.embedding_model` (pgvector `<=>` na Postgresie, cosinus w Pythonie
  gdzie indziej), a bez modelu embeddingów — podobieństwo leksykalne. Intake nowej misji
  dostaje do 4 wspomnień z dopiskiem „zweryfikuj, nie zakładaj".
  Kolumna `embedding_vec vector` nie ma wymiaru ani indeksu (zależą od modelu) — indeks ANN
  dodamy, gdy pamięć przekroczy rząd 10⁴ wpisów.
- **Hunty cykliczne**: misja może mieć własne okno czasowe ⊆ okno operacji. `mission rerun`
  kopiuje hipotezy na nowe okno, `mission diff` porównuje werdykty, findingi i obiekty.
  `schedule run-due` uruchamia zaległe harmonogramy (wołane z crona/timera — OGAR nie ma
  własnego demona harmonogramu) i zapisuje `lead`, gdy pojawiło się coś nowego.
- **Serwer MCP** (`ogar mcp`, stdio, SDK `mcp` 2.x): `list_operations`, `create_mission`,
  `get_findings`, `coverage`, `run_query`. `run_query` idzie przez guard i zwraca
  streszczenie; klient MCP nie ma żadnej ścieżki zapisu do systemów zewnętrznych.
