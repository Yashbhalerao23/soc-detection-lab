# Scheduled Splunk Alerts

I turned four of my detection searches into scheduled Splunk alerts. Each alert runs on a schedule, triggers when its search returns results, and adds an entry to Triggered Alerts.

| Alert | Technique | Detects | Trigger and action |
|---|---|---|---|
| SSH Brute Force | T1110.001 | More than 5 failed SSH logins within 5 minutes | Results > 0, add to Triggered Alerts, severity Medium |
| New Local User Created | T1136.001 | Creation of a local user account (Event ID 4720) | Results > 0, add to Triggered Alerts |
| LSASS Memory Access | T1003.001 | LSASS process access with comsvcs.dll in the call trace | Results > 0, add to Triggered Alerts |
| Encoded PowerShell | T1059.001 | PowerShell started with a Base64-encoded command | Results > 0, add to Triggered Alerts |

The underlying searches are in [detection 12](../detections/12-ssh-bruteforce.md), [detection 01](../detections/01-create-local-account.md), [detection 07](../detections/07-lsass-dump.md) and [detection 03](../detections/03-encoded-powershell.md).

## SSH Brute Force: confirmed firing

The SSH Brute Force alert fired during the Hydra test and appeared in Triggered Alerts (17 Dec 2026, 14:57 IST).

![SSH alert settings](../screenshots/alerts/alert-ssh-bruteforce-config.png)

![SSH alert in Triggered Alerts](../screenshots/alerts/alert-ssh-bruteforce-triggered.png)

## Other alerts

New Local User Created:

![New local user alert](../screenshots/alerts/alert-new-local-user-config.png)

LSASS Memory Access:

![LSASS alert](../screenshots/alerts/alert-lsass-memory-access-config.png)

Encoded PowerShell:

![Encoded PowerShell alert](../screenshots/alerts/alert-encoded-powershell-config.png)

## Next Improvements
- Match each alert's search window to its schedule interval, and run the Encoded PowerShell alert more often, so every run covers all new events.
- Group the SSH alert by source IP and add throttling, so it catches any attacker without producing repeated alerts.
