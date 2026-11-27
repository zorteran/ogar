---
name: scheduled-task-persistence
description: A scheduled task created or changed to keep access or run code later (schtasks.exe, Register-ScheduledTask, the Task Scheduler service).
metadata:
  ogar:
    techniques: [T1053.005]
    datasets: [endpoint.events.process, windows.sysmon_operational, system.security]
    profile: host
---
## Look for
Task creation with a command that runs a script, a binary from a user-writable path, or an interpreter. The task name is free text chosen by the attacker and proves nothing.

## Queries
```find_events
{"dataset": "endpoint.events.process", "filters": [{"field": "process.name", "op": "eq", "values": ["schtasks.exe"]}, {"field": "process.command_line", "op": "contains", "values": ["/create", "/change"]}], "show": ["host.name", "user.name", "process.name", "process.parent.name", "process.command_line"]}
```
```find_events
{"dataset": "endpoint.events.process", "filters": [{"field": "process.command_line", "op": "contains", "values": ["register-scheduledtask", "new-scheduledtask", "schedule.service"]}], "show": ["host.name", "user.name", "process.name", "process.parent.name", "process.command_line"]}
```
```find_events
{"dataset": "system.security", "filters": [{"field": "event.code", "op": "eq", "values": ["4698", "4702"]}], "group_by": ["host.name", "user.name", "event.code"]}
```

## Supports
`schtasks /create` with `/tr` pointing at cmd, powershell, wscript, mshta, rundll32 or at a file under Users, AppData, Temp, ProgramData; `/ru SYSTEM`; a trigger at logon or startup; creation from a remote session or by an account that does not administer the host.

## Refutes
No task creation in process telemetry and no 4698/4702 on hosts that report both.

## False positives
Software updaters (Google, Edge, Adobe, OneDrive) and management agents create tasks under their own vendor paths, usually as SYSTEM from an installer. Inventory or backup scripts scheduled by IT: check the analyst facts.

## Pitfalls
Report the `/tn` name and the `/tr` action exactly as logged. A task that only RUNS (taskhostw.exe, svchost -k netsvcs -s Schedule) is not a task being CREATED. 4698 appears only if object-access auditing is on: its absence proves nothing.
