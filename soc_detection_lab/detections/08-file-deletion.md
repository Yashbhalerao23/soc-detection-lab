# File deletion (T1070.004)

**Tactic:** Defense Evasion

## Test (isolated lab only)
```
Invoke-AtomicTest T1070.004 -TestNumbers 4
```

## Detection (SPL)
```spl
index=sysmon EventCode=1 Image="*\\cmd.exe" (CommandLine="*del *" OR CommandLine="*erase *") earliest=-15m
| rex field=ParentImage "\\\\(?<Parent_Proc>[^\\\\]+)$"
| stats count by _time host User Parent_Proc CommandLine
```

## Finding
PowerShell spawned cmd.exe with a "del /f" command.

## Limitation
The target file did not exist, so this shows an attempted deletion.

## Evidence
![attack](../screenshots/08-file-deletion-attack.png)

![splunk-sysmon](../screenshots/08-file-deletion-splunk-sysmon.png)
