# SOC Detection Home Lab using Splunk

A home lab where I simulated attacks on Windows and Linux systems, detected them in Splunk, mapped them to MITRE ATT&CK and turned one detection into a scheduled alert.

## Lab Architecture

![SOC Lab Architecture](soc_detection_lab/architecture/soc-lab-architecture.png)

## Data Sources and Tools

| Area | Details |
|---|---|
| Windows | Security, System, PowerShell, Defender, Sysmon |
| Web and Linux | IIS access logs, authentication logs |
| Network | pfSense firewall logs |
| Tools | Splunk (SPL), Atomic Red Team, Gobuster, Hydra |

## Network and Firewall Logging

pfSense (virtual machine) sends its firewall logs by syslog to 10.1.1.100, and the logs are collected in Splunk. They are used for the DNS sweep detection. See the [pfSense setup](soc_detection_lab/architecture/pfsense-setup.md).

![pfSense remote logging](soc_detection_lab/screenshots/pfsense-remote-logging.png)

![pfSense LAN rules](soc_detection_lab/screenshots/pfsense-lan-rules.png)

## Detections

| # | Scenario | Technique | Tactic |
|---|---|---|---|
| 01 | [Local account creation](soc_detection_lab/detections/01-create-local-account.md) | T1136.001 | Persistence |
| 02 | [Local account discovery](soc_detection_lab/detections/02-account-discovery.md) | T1087.001 | Discovery |
| 03 | [Encoded PowerShell](soc_detection_lab/detections/03-encoded-powershell.md) | T1059.001 | Execution |
| 04 | [Registry Run key](soc_detection_lab/detections/04-registry-run-key.md) | T1547.001 | Persistence |
| 05 | [Scheduled task](soc_detection_lab/detections/05-scheduled-task.md) | T1053.005 | Persistence |
| 06 | [Process injection](soc_detection_lab/detections/06-process-injection.md) | T1055 | Defense Evasion |
| 07 | [LSASS memory access](soc_detection_lab/detections/07-lsass-dump.md) | T1003.001 | Credential Access |
| 08 | [File deletion (attempted)](soc_detection_lab/detections/08-file-deletion.md) | T1070.004 | Defense Evasion |
| 09 | [File collection and archiving](soc_detection_lab/detections/09-data-collection.md) | T1005 | Collection |
| 10 | [DNS sweep](soc_detection_lab/detections/10-remote-system-discovery.md) | T1018 | Discovery |
| 11 | [Web directory brute force](soc_detection_lab/detections/11-web-directory-bruteforce.md) | T1595.003 | Reconnaissance |
| 12 | [SSH brute force (password guessing)](soc_detection_lab/detections/12-ssh-bruteforce.md) | T1110.001 | Credential Access |

Each detection page has the test command, SPL query, finding, limitations where I found them, and screenshots.

## Scheduled Alert

The SSH brute force detection is saved as a scheduled Splunk alert. It fired and was verified in Triggered Alerts. The page also lists its limitations.

[View the alert](soc_detection_lab/alerts/README.md)

## Sigma Rules

- [Registry Run key](soc_detection_lab/sigma/registry_run_key.yml)
- [LSASS access through comsvcs.dll](soc_detection_lab/sigma/lsass_access_comsvcs.yml)

## SOC Dashboard

The dashboard shows alert severity, detection trends, login activity and network traffic.

![SOC overview](soc_detection_lab/screenshots/dashboard-overview.png)

![Authentication and network](soc_detection_lab/screenshots/dashboard-auth-network.png)

More views: [MITRE and alerts](soc_detection_lab/screenshots/dashboard-mitre-alerts.png) | [Log source health](soc_detection_lab/screenshots/dashboard-log-health.png)

## Incident Report

[LSASS memory access investigation](soc_detection_lab/reports/incident-lsass.md)

## Known Limitations

- My Splunk Cloud trial expired and the lab data is gone, so the screenshots are the evidence. The repo holds the queries and write-ups, not the logs.
- Some detections are tailored to my Atomic Red Team tests and are not production-ready. Detection pages note specific limits.
- Only one detection (SSH brute force) is set up as a scheduled alert. The other 11 are manual searches.
- Detections use different index names (for example main, sysmon, wineventlog, linux), based on where each source was stored during testing.

## Next Improvements

- Rebuild the lab and turn more detections into scheduled alerts, then verify that each one fires.
- Add throttling to the alerts.
- Reduce alert noise from Credential Manager and Defender events.
- Add a short time window to the brute force panel.
- Add two threat hunts (rare parent-child processes and DNS beaconing).

*All testing was done only on my own lab machines.*
