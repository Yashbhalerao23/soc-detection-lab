# SOC Detection Lab with Splunk SIEM and Alerting

**Simulated attacks on Windows and Linux, detected in Splunk, mapped to MITRE ATT&CK, with scheduled alerts, a SOC dashboard, Sigma rules and an incident report.**

## Overview

This home lab recreates the daily workflow of a SOC analyst. I collected logs from Windows, Linux, IIS and a pfSense firewall into **Splunk Cloud (SIEM)**, simulated 12 attack techniques, wrote SPL detections for each one, mapped them to MITRE ATT&CK, and built scheduled alerts, a dashboard, Sigma rules and an incident report.

## What I Built

- **12 detections** across 8 MITRE ATT&CK tactics, each with the test command, SPL query, finding and screenshots.
- **4 scheduled Splunk alerts** (SSH brute force, new local user, LSASS memory access, encoded PowerShell). The SSH alert was confirmed firing in Triggered Alerts.
- **SOC dashboard** showing alert severity, detection trends, login activity, network traffic and log source health.
- **2 Sigma rules** (registry Run key, LSASS access through comsvcs.dll).
- **Incident report** for a simulated LSASS memory access.
- **Log pipeline** from Windows (Sysmon, Security, PowerShell, Defender), IIS, Linux authentication and pfSense firewall into Splunk.

## SIEM and Tools

| Area | Details |
|---|---|
| SIEM | Splunk Cloud (SPL searches, dashboards, scheduled alerts) |
| Windows logs | Security, System, PowerShell, Defender, Sysmon |
| Web and Linux logs | IIS access logs, SSH authentication logs |
| Network logs | pfSense firewall logs |
| Attack simulation | Atomic Red Team, Gobuster, Hydra |
| Detection formats | SPL, Sigma |

## Lab Architecture

![SOC Lab Architecture](soc_detection_lab/architecture/soc-lab-architecture.png)

| Host | IP | Role |
|---|---|---|
| pfSense | 10.1.1.1 | Firewall and gateway |
| Windows 10 + IIS | 10.1.1.100 | Monitored host with Sysmon, PowerShell logging and Defender |
| Kali Linux | 10.1.1.101 | Attacker (Gobuster, Hydra) |
| Linux server | 10.1.1.102 | SSH target with authentication logs |
| Splunk Cloud | n/a | SIEM |

## Network and Firewall Logging

pfSense (virtual machine) sends its logs by syslog to 10.1.1.100, and the logs are collected in Splunk. They are used for the DNS sweep detection. See the [pfSense setup](soc_detection_lab/architecture/pfsense-setup.md).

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

## Scheduled Alerts

| Alert | Technique | Detects |
|---|---|---|
| SSH Brute Force | T1110.001 | Repeated failed SSH logins |
| New Local User Created | T1136.001 | Windows Event ID 4720 |
| LSASS Memory Access | T1003.001 | LSASS access through comsvcs.dll |
| Encoded PowerShell | T1059.001 | PowerShell started with a Base64 command |

Each alert runs on a schedule, triggers when results are returned, and adds an entry to Triggered Alerts. The SSH Brute Force alert was confirmed firing. [View the alerts](soc_detection_lab/alerts/README.md)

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

## Skills Gained

- **SIEM:** Splunk SPL searching, dashboards and scheduled alerts
- **Detection engineering:** writing detections, mapping them to MITRE ATT&CK, writing Sigma rules
- **Log analysis:** Windows Security and Sysmon events, PowerShell script block logging, IIS and Linux authentication logs, firewall logs
- **Attack simulation:** Atomic Red Team, Hydra and Gobuster in an isolated lab
- **Incident response:** triage, investigation and written incident reports
- **Networking and security:** pfSense firewall rules, remote logging and network segmentation

## Next Improvements

- Extend scheduled alerting to more of the 12 detections, with throttling and search windows matched to each schedule.
- Add threat hunts (rare parent-child processes and DNS beaconing) and tune alert noise from Credential Manager and Defender events.

## Disclaimer

All testing was done only on my own isolated lab machines. Results are documented with screenshots from the lab.
