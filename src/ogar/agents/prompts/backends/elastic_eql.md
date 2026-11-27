EQL quick reference (Elasticsearch). Use it for this rule: ES|QL cannot run on this source.
- One event: any where <condition>
  Example: any where event.dataset == "zeek.connection" and destination.port in (23, 2323)
  and cidrMatch(source.ip, "192.0.2.0/24")
- Always put event.dataset == "<dataset>" in the condition. `any` matches every event category.
- Operators: == != < <= > >= and or not, in (a, b). Strings in double quotes.
  Case-insensitive: f : "value", f like~ "*part*", f in~ ("a", "b"). Exists: f != null.
- Functions (camelCase): cidrMatch(ip, "10.0.0.0/8"), startsWith(f, "x"), endsWith(f, "x"),
  stringContains(f, "x"), length(f). There is no CIDR_MATCH, LIKE "..." with |, EVAL or KEEP.
- EQL does NOT aggregate: no STATS, COUNT, BY, thresholds or "more than N". The rule fires on
  each matching event (or on each completed sequence). Put a threshold in the triage steps.
- Ordered events that share a key - at least TWO steps, each a complete `any where ...`:
  sequence by source.ip, destination.ip with maxspan=15m
    [ any where event.dataset == "zeek.connection" and destination.port == 23 ]
    [ any where event.dataset == "zeek.connection" and destination.port == 2323 ]
  No aliases (`as A`), no `where` after the brackets, no comparing one step with another;
  only the `by` fields join the steps. If you do not need an order, write a one-event query.
- Do not filter on @timestamp and do not write index names: both are set for you.
