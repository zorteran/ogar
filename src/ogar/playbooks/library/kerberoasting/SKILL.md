---
name: kerberoasting
description: Requesting service tickets for accounts with SPNs to crack their passwords offline.
metadata:
  ogar:
    techniques: [T1558.003]
    datasets: [system.security]
    profile: host
---
## Look for
One account requesting service tickets (event 4769) for MANY different services in a short time, often with RC4 encryption (type 0x17). Domain controllers log this, not workstations.

## Queries
```find_events
{"dataset": "system.security", "filters": [{"field": "event.code", "op": "eq", "values": ["4769"]}], "group_by": ["host.name", "user.name"]}
```
```find_events
{"dataset": "system.security", "filters": [{"field": "event.code", "op": "eq", "values": ["4769"]}, {"field": "winlog.event_data.TicketEncryptionType", "op": "eq", "values": ["0x17"]}], "group_by": ["user.name", "winlog.event_data.ServiceName"]}
```

## Supports
A user account (not a computer account ending in $) with 4769 events for many distinct ServiceName values within minutes; encryption type 0x17 where the domain normally issues AES (0x12); requests for service accounts the user has no reason to use.

## Refutes
4769 is collected from every domain controller and no account stands out in distinct services requested. Without Security logs from ALL domain controllers this cannot be refuted.

## False positives
Vulnerability scanners and inventory tools request tickets for many services. Old systems that only support RC4. Computer accounts request many tickets as part of normal work.

## Pitfalls
4769 exists only on domain controllers and only if Kerberos service-ticket auditing is on: no events is a telemetry gap, record it as one. The field for the encryption type may be missing in this environment - then count distinct services per user instead.
