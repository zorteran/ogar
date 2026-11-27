---
name: registry-run-key
description: Persistence through Run / RunOnce registry values that start a program at logon.
metadata:
  ogar:
    techniques: [T1547.001]
    datasets: [endpoint.events.registry, endpoint.events.process, windows.sysmon_operational]
    profile: host
---
## Look for
A value written under a Run or RunOnce key whose data points at a script, an interpreter or a file in a user-writable directory.

## Queries
```find_events
{"dataset": "endpoint.events.registry", "filters": [{"field": "registry.path", "op": "contains", "values": ["\\currentversion\\run"]}], "show": ["host.name", "user.name", "process.name", "registry.path", "registry.data.strings"]}
```
```find_events
{"dataset": "endpoint.events.process", "filters": [{"field": "process.name", "op": "eq", "values": ["reg.exe"]}, {"field": "process.command_line", "op": "contains", "values": ["currentversion\\run"]}], "show": ["host.name", "user.name", "process.name", "process.parent.name", "process.command_line"]}
```

## Supports
`reg add ...\CurrentVersion\Run /v <name> /d <command>`; a registry event on a Run or RunOnce path written by reg.exe, powershell.exe, cmd.exe or an unsigned binary; data that launches powershell, cmd, wscript, mshta, rundll32, or a file under AppData, Temp, Public or ProgramData.

## Refutes
No writes to Run or RunOnce paths in registry telemetry on hosts that send it.

## False positives
Installers and updaters (OneDrive, Teams, Edge, vendor agents, security products) write Run values pointing into Program Files under their own signed binaries. A value that existed before the window is not a new write.

## Pitfalls
Quote the value name and its data: the data is the evidence. RunOnce entries delete themselves after use. Registry telemetry is recorded per writing process, so the process column is the writer, not the program that will be started.
