# Create local account (T1136.001)

**Tactic:** Persistence

## Test (isolated lab only)
```
Invoke-AtomicTest T1136.001 -TestNumber 5
```

## Detection (SPL)
```spl
index=* sourcetype="WinEventLog:Security" EventCode=4720
| table _time Account_Name
```
```spl
index=* sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 earliest=-15m
| search Image="*powershell.exe" CommandLine="*New-LocalUser*"
| table _time Image CommandLine ParentImage User
```

## Finding
Event 4720 recorded the new account T1136.001_PowerShell. Sysmon recorded the New-LocalUser command.

## Limitation
The 4720 event (00:17) and the Sysmon event (15:52) are from different runs. No matching 4720 is shown for the 15:52 run.

## Evidence
![attack](../screenshots/01-create-local-account-attack.png)

![splunk-4720](../screenshots/01-create-local-account-splunk-4720.png)

![splunk-sysmon](../screenshots/01-create-local-account-splunk-sysmon.png)
