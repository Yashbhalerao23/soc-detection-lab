# pfSense Firewall and Log Forwarding

pfSense CE 2.9.2 runs as a VMware virtual machine and sits between the lab network and the outside. Its LAN address is 10.1.1.1. Its logs are used in [detection 10 (DNS sweep)](../detections/10-remote-system-discovery.md).

![pfSense dashboard](../screenshots/pfsense-dashboard.png)

## Remote logging
pfSense sends its logs by syslog (UDP) to 10.1.1.100 on port 514. The "Everything" option is selected, so system, firewall, and DNS events are all sent. The logs are collected in Splunk.

![pfSense remote logging](../screenshots/pfsense-remote-logging.png)

## LAN firewall rules
| Rule | Purpose |
|---|---|
| Anti-Lockout Rule | Keeps access to the web interface |
| SUSPICIOUS_PORTS (C2 and common reverse shell) | Blocks ports commonly used by C2 and reverse shells |
| Allow Splunk Cloud forwarding | Allows log forwarding to Splunk Cloud (31 states, 1.92 MiB of traffic in the capture) |
| ICMP package capture | Allows ICMP |
| Default allow LAN to any | Allows other LAN traffic so attacks between lab machines can be generated and detected |

![pfSense LAN rules](../screenshots/pfsense-lan-rules.png)

The WAN side uses the default pfSense rules: block bogon networks and block and log inbound traffic.
