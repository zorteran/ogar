---
name: shadow-copy-deletion
description: Deleting volume shadow copies or backup catalogues before encrypting or destroying data.
metadata:
  ogar:
    techniques: [T1490]
    datasets: [endpoint.events.process, windows.sysmon_operational]
    profile: host
---
## Look for
The few specific commands that destroy recovery points. They are rare in normal operation, so one real hit matters and zero hits is a meaningful answer.

## Queries
```find_events
{"dataset": "endpoint.events.process", "filters": [{"field": "process.name", "op": "eq", "values": ["vssadmin.exe", "wbadmin.exe", "bcdedit.exe", "diskshadow.exe", "wmic.exe"]}], "show": ["host.name", "user.name", "process.name", "process.parent.name", "process.command_line"]}
```
```find_events
{"dataset": "endpoint.events.process", "filters": [{"field": "process.command_line", "op": "contains", "values": ["delete shadows", "shadowcopy delete", "delete catalog", "resize shadowstorage", "recoveryenabled no"]}], "show": ["host.name", "user.name", "process.name", "process.parent.name", "process.command_line"]}
```

## Supports
`vssadmin delete shadows /all /quiet`, `wmic shadowcopy delete`, `wbadmin delete catalog -quiet`, `bcdedit /set ... recoveryenabled no`, PowerShell removing Win32_ShadowCopy objects. Several of them on one host within minutes is close to certain.

## Refutes
The process names above do not appear at all, or appear only with listing arguments, on every host that sends process telemetry. With full host coverage this hypothesis CAN be refuted.

## False positives
Backup software and administrators run `vssadmin list shadows` and `wbadmin get versions`. Storage maintenance may resize shadow storage. Listing is not deleting.

## Pitfalls
A hit must show the command line itself: a count of events is not evidence. Processes with an EMPTY command line (system processes recorded when the sensor started) match nothing here; if a query returns them, the query is wrong, not the host compromised.
