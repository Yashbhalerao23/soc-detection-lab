# Incident report: LSASS memory access (simulated)

- **Host:** DESKTOP-9QM7HVQ
- **Time:** 2026-12-15 18:07:59
- **Severity:** Critical
- **Technique:** T1003.001

## Detection
Sysmon Event ID 10: rundll32.exe accessed lsass.exe with GrantedAccess 0x1FFFFF, and the call trace included comsvcs.dll.

## Analysis
This pattern is consistent with dumping LSASS memory to steal credentials. It matches an Atomic Red Team test I ran, so it is an authorised simulation. The evidence shows the memory access; I did not verify that a dump file was written.

## Response in a real incident
1. Isolate the host.
2. Preserve logs and memory, and look for a dump file.
3. Reset credentials of accounts that had logged on to the host.
4. Trace the parent process and check other hosts.

## Prevention
Enable LSA protection and Credential Guard, and limit local administrator rights.
