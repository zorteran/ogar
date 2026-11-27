---
name: encoded-powershell
description: PowerShell started with an encoded or hidden command line, or downloading and running code in memory.
metadata:
  ogar:
    techniques: [T1059.001, T1027.010]
    datasets: [endpoint.events.process, windows.powershell_operational, windows.sysmon_operational]
    profile: host
---
## Look for
Who started PowerShell and how: the parent process and the switches tell more than the encoded text.

## Queries
```find_events
{"dataset": "endpoint.events.process", "filters": [{"field": "process.name", "op": "eq", "values": ["powershell.exe", "pwsh.exe"]}, {"field": "process.command_line", "op": "contains", "values": ["-enc", "-w hidden", "-nop", "downloadstring", "iex", "frombase64string"]}], "show": ["host.name", "user.name", "process.name", "process.parent.name", "process.command_line"]}
```
```find_events
{"dataset": "endpoint.events.process", "filters": [{"field": "process.name", "op": "eq", "values": ["powershell.exe", "pwsh.exe"]}], "group_by": ["host.name", "process.parent.name", "user.name"]}
```

## Supports
A parent that should not start a shell: winword.exe, excel.exe, outlook.exe, mshta.exe, wscript.exe, a browser, a service binary. `-EncodedCommand` together with `-WindowStyle Hidden` or `-NoProfile`; download-and-execute (`IEX`, `DownloadString`, `Net.WebClient`, `Invoke-WebRequest ... | iex`); a child process or network connection right after.

## Refutes
PowerShell only with plain script paths or interactive use by administrators, on hosts that send process telemetry.

## False positives
Remote administration encodes every command: WinRM (parent wsmprovhost.exe or winrshost.exe), Ansible, SCCM, monitoring agents. That is real remote execution but usually an administrator - check the account, the source and the analyst facts before calling it an attack.

## Pitfalls
Do not decode base64 yourself and do not guess its content: report the switches, the parent, the account and the host. The same encoded command on many hosts at once is typical of management tooling.
