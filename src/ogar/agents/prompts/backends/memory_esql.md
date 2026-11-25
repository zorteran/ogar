Query language (test backend, tiny ES|QL subset):
FROM <pattern> | WHERE field == "value" AND other != 3 | KEEP a, b | STATS n = COUNT(*) BY a
| SORT a DESC | LIMIT 10. Nothing else is supported.
