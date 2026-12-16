# Scheduled task (T1053.005)

**Tactic:** Persistence

## Test (isolated lab only)
```
Invoke-AtomicTest T1053.005 -TestNumber 1
```

## Detection (SPL)
```spl
index=* sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 earliest=-15m
| search Image="*schtasks.exe"
| table _time Image CommandLine ParentImage User
```

## Finding
schtasks.exe created logon and startup tasks that launch calc.exe.

## Evidence
![attack](../screenshots/05-scheduled-task-attack.png)

![task-scheduler](../screenshots/05-scheduled-task-task-scheduler.png)

![splunk-sysmon](../screenshots/05-scheduled-task-splunk-sysmon.png)
