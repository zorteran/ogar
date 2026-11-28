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
An account requesting service tickets (event 4769) for services that are USER accounts, with RC4 encryption (type 0x17) where the domain normally issues AES (0x12). Many services at once is the noisy form; one RC4 ticket for a user-account service is the targeted form. Domain controllers log this, not workstations.

## Queries
```find_events
{"dataset": "system.security", "filters": [{"field": "event.code", "op": "eq", "values": ["4769"]}], "group_by": ["host.name", "user.name"]}
```
```find_events
{"dataset": "system.security", "filters": [{"field": "event.code", "op": "eq", "values": ["4769"]}, {"field": "winlog.event_data.TicketEncryptionType", "op": "eq", "values": ["0x17"]}], "group_by": ["user.name", "winlog.event_data.ServiceName"]}
```

## Supports
A user account (not a computer account ending in $) with a 4769 event whose ServiceName is a user account (not ending in $, not krbtgt) and whose encryption type is 0x17 while almost all other tickets are 0x12 - one such event is enough to support; many distinct ServiceName values within minutes make it stronger.

## Refutes
4769 is collected from every domain controller and no account stands out in distinct services requested. Without Security logs from ALL domain controllers this cannot be refuted.

## False positives
Vulnerability scanners and inventory tools request tickets for many services. Old systems that only support RC4. Computer accounts request many tickets as part of normal work.

## Pitfalls
4769 exists only on domain controllers and only if Kerberos service-ticket auditing is on: no events is a telemetry gap, record it as one. The hosts that log 4769 ARE the domain controllers. In 4769 the requester is TargetUserName (user@REALM), the requested account is ServiceName and the client address is IpAddress / source.ip; SubjectUserName is empty in this event - that is normal, not a gap. Always run the 0x17 query: do not judge by service names like HTTP/ or MSSQLSvc/, the event shows the account name, not the SPN. The field for the encryption type may be missing in this environment - then count distinct services per user instead.
