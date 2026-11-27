---
name: ad-recon-builtin-tools
description: Active Directory reconnaissance with tools that ship with Windows (net, nltest, dsquery, whoami, ADSI queries from PowerShell).
metadata:
  ogar:
    techniques: [T1087.002, T1069.002, T1018, T1482, T1201]
    datasets: [endpoint.events.process, windows.sysmon_operational, system.security]
    profile: host
---
## Look for
Bursts of account, group, computer and trust enumeration from ONE account on ONE host within minutes. A single `whoami` or `net use` is normal; the sequence is the signal.

## Queries
```find_events
{"dataset": "endpoint.events.process", "filters": [{"field": "process.name", "op": "eq", "values": ["net.exe", "net1.exe", "nltest.exe", "dsquery.exe", "dsget.exe", "csvde.exe", "ldifde.exe"]}], "group_by": ["host.name", "user.name", "process.name"]}
```
```find_events
{"dataset": "endpoint.events.process", "filters": [{"field": "process.command_line", "op": "contains", "values": ["/domain", "/dclist", "domain_trusts", "adsisearcher", "directorysearcher"]}], "show": ["host.name", "user.name", "process.name", "process.parent.name", "process.command_line"]}
```

## Supports
`net group ... /domain`, `net user /domain`, `net accounts /domain`, `nltest /dclist` or `/domain_trusts` run close together by the same user. PowerShell command lines with `[adsisearcher]` or `DirectorySearcher` listing users, groups or computers. Enumeration started from a service account or from a remote session (parent wsmprovhost.exe, winrshost.exe, sshd.exe).

## Refutes
None of these command lines on hosts that send process telemetry.

## False positives
Logon scripts and administrators use `net use`, `net time`, `net localgroup`. Monitoring agents call `nltest /dsgetdc`. Judge by the arguments, the account and whether several different enumerations follow each other.

## Pitfalls
net.exe starts net1.exe with the same arguments: one command gives two process events, do not count it twice. Group by user and host before calling it a burst.
