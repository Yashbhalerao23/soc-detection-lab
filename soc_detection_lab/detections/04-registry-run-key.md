# Registry Run key (T1547.001)

**Tactic:** Persistence

## Test (isolated lab only)
```
Invoke-AtomicTest T1547.001 -TestNumbers 1
```

## Detection (SPL)
```spl
index=* sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=13 TargetObject="*CurrentVersion\\Run*" earliest=-15m
| table _time Image TargetObject Details User
```

## Finding
reg.exe set a Run value named "Atomic Red Team".

## Evidence
![attack](../screenshots/04-registry-run-key-attack.png)

![splunk-sysmon](../screenshots/04-registry-run-key-splunk-sysmon.png)
