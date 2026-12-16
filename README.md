# SOC Detection Home Lab using Splunk

A home lab where I simulated attacks on Windows and Linux systems, detected them in Splunk and mapped them to MITRE ATT&CK.

## Lab Architecture

![SOC Lab Architecture](architecture/soc-lab-architecture.png)

## Data Sources and Tools

| Area | Details |
|---|---|
| Windows | Security, System, PowerShell, Defender, Sysmon |
| Web and Linux | IIS access logs, authentication logs |
| Network | pfSense firewall logs |
| Tools | Splunk (SPL), Atomic Red Team, Gobuster, Hydra |

## Detections

| # | Scenario | Technique | Tactic |
|---|---|---|---|
| 01 | [Local account creation](detections/01-create-local-account.md) | T1136.001 | Persistence |
| 02 | [Local account discovery](detections/02-account-discovery.md) | T1087.001 | Discovery |
| 03 | [Encoded PowerShell](detections/03-encoded-powershell.md) | T1059.001 | Execution |
| 04 | [Registry Run key](detections/04-registry-run-key.md) | T1547.001 | Persistence |
| 05 | [Scheduled task](detections/05-scheduled-task.md) | T1053.005 | Persistence |
| 06 | [Process injection](detections/06-process-injection.md) | T1055 | Defense Evasion |
| 07 | [LSASS memory access](detections/07-lsass-dump.md) | T1003.001 | Credential Access |
| 08 | [File deletion (attempted)](detections/08-file-deletion.md) | T1070.004 | Defense Evasion |
| 09 | [File collection and archiving](detections/09-data-collection.md) | T1005 | Collection |
| 10 | [DNS sweep](detections/10-remote-system-discovery.md) | T1018 | Discovery |
| 11 | [Web directory brute force](detections/11-web-directory-bruteforce.md) | T1595.003 | Reconnaissance |
| 12 | [SSH brute force (password guessing)](detections/12-ssh-bruteforce.md) | T1110.001 | Credential Access |

Each detection page has the test command, SPL query, finding and screenshots.

## Sigma Rules

- [Registry Run key](sigma/registry_run_key.yml)
- [LSASS access through comsvcs.dll](sigma/lsass_access_comsvcs.yml)

## SOC Dashboard

The dashboard shows alert severity, detection trends, login activity and network traffic.

![SOC overview](screenshots/dashboard-overview.png)
![Authentication and network](screenshots/dashboard-auth-network.png)

More views: [MITRE and alerts](screenshots/dashboard-mitre-alerts.png) | [Log source health](screenshots/dashboard-log-health.png)

## Incident Report

[LSASS memory access investigation](reports/incident-lsass.md)

## Next Improvements

- Reduce alert noise from Credential Manager and Defender events.
- Add a short time window to the brute force panel.
- Turn key searches into scheduled alerts.

*All testing was done only on my own lab machines.*
