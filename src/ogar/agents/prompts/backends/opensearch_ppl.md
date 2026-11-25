PPL quick reference (OpenSearch):
- Shape: source=<index-pattern> | where <cond> | eval x = <expr> | stats count() as n by <field>
  | sort - n | fields <fields> | head 20
- Equality is =, strings use single quotes: where destination.ip = '203.0.113.7' and port != 22.
- Pattern match: where like(dns.question.name, '%.example.test').
- Aggregates: count(), distinct_count(f), min(f), max(f), avg(f), sum(f). Rare/top: top 10 f.
- Field names are ECS, dotted; write `@timestamp` in backticks.
- Do NOT filter on time: the window is applied for you. Do not add a large head.
- Not available: describe, show, subsearches, join, lookup.
