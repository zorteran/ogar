ES|QL quick reference (Elasticsearch):
- Shape: FROM <index-pattern> | WHERE <cond> | EVAL x = <expr> | STATS n = COUNT(*) BY <field>
  | SORT n DESC | KEEP <fields> | LIMIT 20
- Equality is ==, text match is LIKE "*abc*" or RLIKE "regex"; combine with AND / OR / NOT.
- Strings use double quotes. Field names are ECS, dotted: source.ip, destination.port,
  event.dataset, dns.question.name, process.command_line, process.parent.name, host.name.
- Aggregates: COUNT(*), COUNT_DISTINCT(f), MIN(f), MAX(f), AVG(f), SUM(f), VALUES(f).
- Time buckets: STATS n = COUNT(*) BY bucket = BUCKET(@timestamp, 1 hour).
- Null checks: f IS NULL / f IS NOT NULL. Length: LENGTH(f). Lowercase: TO_LOWER(f).
- Do NOT filter on @timestamp: the time window is applied for you. Do not add a huge LIMIT.
- Reserved words cannot be aliases: first, last, limit, by, from, where. Use first_seen etc.
- Not available: ROW, SHOW, ENRICH, subqueries.
