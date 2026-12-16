# SSH password guessing (T1110.001)

**Tactic:** Credential Access

## Test (isolated lab only)
```
hydra -l <user> -P /usr/share/wordlists/fasttrack.txt -t 1 -W 1 ssh://10.1.1.102
```

## Detection (SPL)
```spl
index=linux sourcetype=linux_secure "Failed password" "10.1.1.101"
| bin _time span=1m
| stats count as failed_attempts by _time
| where failed_attempts > 5
```

## Finding
132 failed SSH logins from 10.1.1.101 in 15 minutes.

## Evidence
![attack](../screenshots/12-ssh-bruteforce-attack.png)

![splunk-detection](../screenshots/12-ssh-bruteforce-splunk-detection.png)
