---
name: local-account-creation
description: A new local account created on a host, often then added to the local Administrators group.
metadata:
  ogar:
    techniques: [T1136.001, T1098]
    datasets: [endpoint.events.process, system.security, windows.sysmon_operational]
    profile: host
---
## Look for
Account creation outside provisioning, especially followed by adding the account to Administrators or Remote Desktop Users.

## Queries
```find_events
{"dataset": "system.security", "filters": [{"field": "event.code", "op": "eq", "values": ["4720", "4722", "4732", "4728"]}], "show": ["host.name", "event.code", "user.name", "winlog.event_data.TargetUserName", "winlog.event_data.SubjectUserName"]}
```
```find_events
{"dataset": "endpoint.events.process", "filters": [{"field": "process.command_line", "op": "contains", "values": ["/add", "new-localuser", "add-localgroupmember"]}], "show": ["host.name", "user.name", "process.name", "process.parent.name", "process.command_line"]}
```

## Supports
Event 4720 (account created) on a server or workstation, and 4732 (added to a local group) for the same name shortly after. `net user <name> <password> /add`, `net localgroup administrators <name> /add`, `New-LocalUser`. In 4720 the creator is SubjectUserName and the new account is TargetUserName.

## Refutes
No 4720 and no `/add` command lines on hosts that send Security and process events.

## False positives
Deployment tools and LAPS-style management create or rename local admin accounts; domain controllers log 4720 for every DOMAIN account created by the helpdesk. Check who created it and from which host.

## Pitfalls
Name the NEW account (TargetUserName), not the account that ran the command. On a domain controller a "local" account is a domain account: say which it is.
