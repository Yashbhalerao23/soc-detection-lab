# Local account discovery (T1087.001)

**Tactic:** Discovery

## Test (isolated lab only)
```
Invoke-AtomicTest T1087.001 -TestNumbers 9
```

## Detection (SPL)
```spl
index=* sourcetype="WinEventLog:Microsoft-Windows-PowerShell/Operational" EventCode=4104 earliest=-15m
| table _time ComputerName Message
```
```spl
index=* sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 earliest=-15m
| search CommandLine="*Get-LocalUser*" OR CommandLine="*net user*" OR CommandLine="*cmdkey*"
| table _time Image CommandLine ParentImage User
```

## Finding
PowerShell spawned "net user" and "cmdkey /list".

## Evidence
![attack](../screenshots/02-account-discovery-attack.png)

![splunk-4104](../screenshots/02-account-discovery-splunk-4104.png)

![splunk-sysmon](../screenshots/02-account-discovery-splunk-sysmon.png)
