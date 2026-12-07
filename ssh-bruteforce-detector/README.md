# SSH Brute-Force Detector

A small Python tool that reads a Linux `auth.log` and flags SSH brute-force activity — the kind of
detection a SOC analyst writes or tunes in a SIEM.

## What it detects
| Pattern | MITRE ATT&CK | Severity |
|---|---|---|
| ≥ N failed logins from one IP within T seconds, same user | T1110.001 Password Guessing | HIGH |
| Same, but across 3+ different usernames | T1110.003 Password Spraying | HIGH |
| A **successful** login from that IP after the failures | T1078 Valid Accounts | CRITICAL |

Slow, spread-out failures (normal typos) are **not** flagged — the sliding time window filters them out.

## Run it
```bash
python detector.py sample_logs/auth.log
python detector.py /var/log/auth.log --threshold 5 --window 60 --json alerts.json
python -m unittest -v
```
No external libraries — standard Python 3 only.

## Sample output
```
[CRITICAL] 192.168.56.30 - 5 failed logins
  Users    : msfadmin
  MITRE    : T1110.001 Password Guessing
  SUCCESS  : msfadmin at 2026-12-07T10:05:30  <-- Possible account compromise (MITRE T1078 Valid Accounts)

[HIGH] 203.0.113.45 - 5 failed logins
  Users    : admin, guest, oracle, test, ubuntu
  MITRE    : T1110.003 Password Spraying
```

## How it works
1. Regex parses `Failed password` and `Accepted` lines from sshd.
2. Failures are grouped by source IP and sorted by time.
3. A sliding window counts failures inside `--window` seconds; reaching `--threshold` raises an alert.
4. The alert is upgraded to CRITICAL if the same IP later logs in successfully.

## Tested in my lab
<!-- TODO: keep this section only after you have actually done it, and add your screenshot. -->
I generated real failures with `hydra` from Kali against the Ubuntu server and ran the
detector on the server's `/var/log/auth.log`. The same attack also triggered Wazuh rule
5712 (SSHD brute force) — see [../wazuh-home-lab](../wazuh-home-lab/).

## Ideas to extend
- Read from `journalctl` instead of a file
- Auto-block with `ufw` (active response)
- GeoIP lookup for source IPs
