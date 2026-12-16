# LSASS memory access (T1003.001)

**Tactic:** Credential Access

## Test (isolated lab only)
```
Invoke-AtomicTest T1003.001 -TestNumbers 2
```

## Detection (SPL)
```spl
index=* sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=10 TargetImage="*lsass.exe" earliest=-15m
| eval UsesComsvcs=if(match(CallTrace, "comsvcs\.dll"), "Yes", "No")
| table _time SourceImage GrantedAccess UsesComsvcs
```

## Finding
rundll32.exe accessed lsass.exe with full access (0x1FFFFF) through comsvcs.dll.

## Evidence
![attack](../screenshots/07-lsass-dump-attack.png)

![splunk-events](../screenshots/07-lsass-dump-splunk-events.png)

![splunk-lsass](../screenshots/07-lsass-dump-splunk-lsass.png)
