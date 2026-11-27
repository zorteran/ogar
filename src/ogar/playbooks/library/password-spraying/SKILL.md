---
name: password-spraying
description: Trying one or a few passwords against many accounts to avoid lockouts.
metadata:
  ogar:
    techniques: [T1110.003, T1110.001]
    datasets: [system.security]
    profile: host
---
## Look for
Many DIFFERENT target accounts failing from ONE source in a short window, with few attempts per account. Brute force is the opposite shape: many failures for one account.

## Queries
```find_events
{"dataset": "system.security", "filters": [{"field": "event.code", "op": "eq", "values": ["4625", "4771", "4776"]}], "group_by": ["host.name", "event.code", "source.ip"]}
```
```find_events
{"dataset": "system.security", "filters": [{"field": "event.code", "op": "eq", "values": ["4625", "4771"]}], "group_by": ["source.ip", "user.name"], "limit": 100}
```

## Supports
One source address or one host with failed logons for dozens of distinct accounts within minutes; the same failure reason for all; a success (4624) for one of them right after the failures, from the same source.

## Refutes
Failed logons are collected from all domain controllers and no source touches more than a handful of accounts.

## False positives
A service with an expired password fails for ONE account many times. A misconfigured application server or a VPN concentrator is the source for many users, mostly successful. Password changes cause a short burst of failures for the user's own devices.

## Pitfalls
Count DISTINCT accounts per source, not events. 4771 (Kerberos pre-authentication failed) appears on domain controllers, 4625 on the host being logged on to: use both. If source.ip is empty in these events, group by host.name and say that the source is unknown.
