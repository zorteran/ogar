ES|QL quick reference (Elasticsearch):
- Shape: FROM <index-pattern> | WHERE <cond> | EVAL x = <expr> | STATS n = COUNT(*) BY <field>
  | SORT n DESC | KEEP <fields> | LIMIT 20
- Equality is ==, text match is LIKE "*abc*" or RLIKE "regex"; combine with AND / OR / NOT.
  To test "contains", write f LIKE "*abc*" - not LOCATE.
- Strings use double quotes. Field names are ECS, dotted: source.ip, destination.port,
  event.dataset, dns.question.name, process.command_line, process.parent.name, host.name.
- Aggregates: COUNT(*), COUNT_DISTINCT(f), MIN(f), MAX(f), AVG(f), SUM(f), VALUES(f).
- Time buckets: STATS n = COUNT(*) BY bucket = BUCKET(@timestamp, 1 hour).
- Null checks: f IS NULL / f IS NOT NULL. Strings: LENGTH(f), TO_LOWER(f), SUBSTRING(f, start,
  len), LOCATE(f, "x") (the field first), SPLIT(f, "."), MV_COUNT(x), STARTS_WITH(f, "x"), ENDS_WITH(f, "x").
- Conditional count: SUM(CASE(cond, 1, 0)). There is no COUNT_IF, POSITION, INDEX_OF, REGEXP.
- A field must exist: use only names you have seen in results or in find_fields output.
- Keyword fields compare to quoted values, also when they look numeric: event.code == "4624".
- IP fields: source.ip == "10.1.2.3" or CIDR_MATCH(source.ip, "10.0.0.0/8"). No LIKE,
  STARTS_WITH or wildcards on an IP; TO_STRING(source.ip) before CONCAT.
- Fields with several values (event.type, event.category, event.action, related.ip, tags,
  dns.answers.data, host.ip, process.args): ==, !=, IN and LIKE silently drop those events, so
  the query is REJECTED. Write MV_CONTAINS(event.action, "start") or MATCH(event.action,
  "start") (MATCH also takes IPs and CIDRs); prefer find_events, which does it for you.
- Never put a backslash in a LIKE pattern: write ? for it, e.g. LIKE "*?Temp?*.exe".
- Do NOT filter on @timestamp: the time window is applied for you. Do not add a huge LIMIT.
- Reserved words cannot be aliases: first, last, limit, by, from, where. Use first_seen etc.
- Not available: ROW, SHOW, ENRICH, subqueries.
- `alias:index` in FROM is a remote cluster (a sensor): FROM filebeat-*, sonda01:filebeat-*. Use only
  the targets listed in QUERY TEMPLATE. An INCOMPLETE line means a cluster did not answer: say so,
  never treat its silence as "nothing happened".
