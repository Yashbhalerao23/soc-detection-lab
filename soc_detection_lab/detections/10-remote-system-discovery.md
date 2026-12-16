# DNS sweep (remote system discovery) (T1018)

**Tactic:** Discovery

## Test (isolated lab only)
```
Invoke-AtomicTest T1018 -TestNumber 8
```

## Detection (SPL)
```spl
index=sysmon (EventCode=1 OR EventID=1) Image="*\\nslookup.exe" earliest=-30m
| table _time host user ParentImage Image CommandLine
| sort 0 - _time
```
```spl
index=pfsense
| rex field=_raw "^(?:[^,]*,){10}(?<iface>[^,]*),(?<reason>[^,]*),(?<fw_action>[^,]*),(?<fw_dir>[^,]*),4,(?:[^,]*,){7}(?<proto>[^,]*),[^,]*,(?<src_ip>[^,]*),(?<dest_ip>[^,]*),(?<sport>[^,]*),(?<dport>[^,]*)"
| where dport=53
| bin _time span=1m
| stats count by _time src_ip dest_ip
| where count>=50
```

## Finding
Sysmon showed repeated nslookup runs; pfSense showed 499 DNS requests in one minute from 10.1.1.100.

## Evidence
![attack](../screenshots/10-remote-system-discovery-attack.png)

![splunk-sysmon](../screenshots/10-remote-system-discovery-splunk-sysmon.png)

![splunk-pfsense](../screenshots/10-remote-system-discovery-splunk-pfsense.png)
