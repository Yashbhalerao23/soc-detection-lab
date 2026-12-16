# Process injection (T1055)

**Tactic:** Defense Evasion

## Test (isolated lab only)
```
Invoke-AtomicTest T1055 -TestNumbers 9
```

## Detection (SPL)
```spl
index=* sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" (EventCode=8 OR EventCode=10) earliest=-24h
| rex field=SourceImage "(?<SourceProc>[^\\\\]+)$"
| rex field=TargetImage "(?<TargetProc>[^\\\\]+)$"
| search SourceProc="CreateRemoteThread.exe" OR TargetProc="CreateRemoteThread.exe" OR TargetProc="WerFault.exe" OR (SourceProc="werfault.exe" AND TargetProc="calc.exe")
| table _time SourceProc TargetProc TargetProcessId GrantedAccess
```
```spl
index=wineventlog EventCode=1116
| stats count by _time host EventCode Message
| sort - _time
```

## Finding
Sysmon showed CreateRemoteThread.exe acting on WerFault.exe (PID 9752, matching the test output). Filtering reduced 1,522 process events to 4.

## Limitation
The Defender alert (16:28) is earlier than the Sysmon events shown (17:32), so it is not evidence for this specific run. The filter is tailored to this test.

## Evidence
![attack](../screenshots/06-process-injection-attack.png)

![splunk-filtered](../screenshots/06-process-injection-splunk-filtered.png)

![splunk-unfiltered](../screenshots/06-process-injection-splunk-unfiltered.png)

![defender-1116](../screenshots/06-process-injection-defender-1116.png)
