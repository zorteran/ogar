---
name: lsass-memory-dump
description: Dumping the memory of lsass.exe to steal credentials (comsvcs.dll MiniDump, procdump, Task Manager, direct handle access).
metadata:
  ogar:
    techniques: [T1003.001]
    datasets: [endpoint.events.process, windows.sysmon_operational]
    profile: host
---
## Look for
A process that creates a dump of lsass.exe or opens it with read-memory rights. The dump itself is usually made by a signed Windows binary, so the command line matters more than the process name.

## Queries
```find_events
{"dataset": "endpoint.events.process", "filters": [{"field": "process.command_line", "op": "contains", "values": ["comsvcs", "minidump", "procdump", "lsass"]}], "show": ["host.name", "user.name", "process.name", "process.parent.name", "process.command_line"]}
```
```find_events
{"dataset": "windows.sysmon_operational", "filters": [{"field": "event.code", "op": "eq", "values": ["10"]}, {"field": "winlog.event_data.TargetImage", "op": "ends_with", "values": ["lsass.exe"]}], "group_by": ["host.name", "process.name"]}
```

## Supports
rundll32.exe with comsvcs.dll and MiniDump plus a process id; procdump with -ma or lsass; a .dmp file written right after. Sysmon event 10 on lsass.exe from a process that is not an antivirus or the system itself.

## Refutes
No such command lines and no unusual process opening lsass.exe on hosts that DO send process telemetry.

## False positives
Endpoint protection agents and Windows itself (MsMpEng.exe, wininit.exe, csrss.exe, the EDR sensor) open lsass.exe all the time: event 10 alone is not a finding. Crash dumps collected by administrators with documented tools.

## Pitfalls
"contains" with several values means ANY of them: check the command line you got back, do not report the count. A process named lsass.exe that merely appears in results is not a dump.
