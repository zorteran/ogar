ES|QL quick reference (Elasticsearch):
- Shape: FROM <index-pattern> | WHERE <cond> | EVAL x = <expr> | STATS n = COUNT(*) BY <field>
  | SORT n DESC | KEEP <fields> | LIMIT 20
- Equality is ==, text match is LIKE "*abc*" or RLIKE "regex"; combine with AND / OR / NOT.
- Strings use double quotes. Field names are ECS, dotted: source.ip, destination.port,
  event.dataset, dns.question.name, process.command_line, process.parent.name, host.name.
- Aggregates: COUNT(*), COUNT_DISTINCT(f), MIN(f), MAX(f), AVG(f), SUM(f), VALUES(f).
- Time buckets: STATS n = COUNT(*) BY bucket = BUCKET(@timestamp, 1 hour).
- Null checks: f IS NULL / f IS NOT NULL. Strings: LENGTH(f), TO_LOWER(f), SUBSTRING(f, start,
  len), LOCATE(substr, f), SPLIT(f, "."), MV_COUNT(x), STARTS_WITH(f, "x"), ENDS_WITH(f, "x").
- Conditional count: SUM(CASE(cond, 1, 0)). There is no COUNT_IF, POSITION, INDEX_OF, REGEXP.
- A field must exist: use only names you have seen in results or in find_fields output.
- Do NOT filter on @timestamp: the time window is applied for you. Do not add a huge LIMIT.
- Reserved words cannot be aliases: first, last, limit, by, from, where. Use first_seen etc.
- Not available: ROW, SHOW, ENRICH, subqueries.
