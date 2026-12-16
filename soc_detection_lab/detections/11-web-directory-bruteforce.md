# Web directory brute force (T1595.003)

**Tactic:** Reconnaissance

## Test (isolated lab only)
```
gobuster dir -u http://10.1.1.100:8081 -w /usr/share/wordlists/dirb/common.txt -s 200,204,301,302,401,403 -b "" -t 20 --no-error
```

## Detection (SPL)
```spl
index="main" sourcetype="ms:iis:auto" source="*W3SVC3*" NOT "#*" "10.1.1.101"
| rex "\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+\S+\s+(?<uri>\S+)\s+\S+\s+\d+\s+\S+\s+(?<src_ip>\S+)\s+(?<u>\S+)"
| bin _time span=1m
| stats count as hits dc(uri) as paths values(u) as ua by _time src_ip
| where hits > 50
```

## Finding
10.1.1.101 requested 4,615 unique paths in one minute with the gobuster user agent.

## Limitation
IIS log times are in UTC.

## Evidence
![attack](../screenshots/11-web-directory-bruteforce-attack.png)

![splunk-iis-logs](../screenshots/11-web-directory-bruteforce-splunk-iis-logs.png)

![splunk-detection](../screenshots/11-web-directory-bruteforce-splunk-detection.png)
