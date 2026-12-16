# Encoded and obfuscated PowerShell (T1059.001)

**Tactic:** Execution

## Test (isolated lab only)
```
Invoke-AtomicTest T1059.001 -TestNumber 17
```

## Detection (SPL)
```spl
index=* sourcetype="WinEventLog:Microsoft-Windows-PowerShell/Operational" EventCode=4104 earliest=-15m
| table _time ComputerName Message
```
```spl
index=* sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 earliest=-10m
| search Image="*powershell.exe"
| eval ShortCommand=substr(CommandLine,1,50)
| table _time Image ShortCommand ParentImage User
```

## Finding
cmd.exe started "powershell.exe -e <base64>". Script block logging (4104) exposed the obfuscated code and the decoded Write-Host command.

## Evidence
![attack](../screenshots/03-encoded-powershell-attack.png)

![splunk-4104](../screenshots/03-encoded-powershell-splunk-4104.png)

![splunk-sysmon](../screenshots/03-encoded-powershell-splunk-sysmon.png)
