# Wazuh SIEM Home Lab

A small SOC lab: a Wazuh SIEM collecting logs from a Linux host, attacked from Kali, with the
alerts investigated the way a SOC Level 1 analyst would.

## Lab setup
| Machine | OS | Role | IP (host-only) | RAM |
|---|---|---|---|---|
| lab-server | Ubuntu Server 22.04 | Wazuh 4.14 manager + indexer + dashboard (all-in-one) | 192.168.56.10 | 4 GB |
| kali | Kali Linux 2025.3 | Attacker | 192.168.56.103 | 3 GB |
| metasploitable | Metasploitable 2 | Vulnerable target (isolated) — *planned* | — | 512 MB |

Network: VirtualBox host-only `192.168.56.0/24`, isolated from the internet.

## 1. Install Wazuh (all-in-one)
```bash
curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh
sudo bash ./wazuh-install.sh -a
# Dashboard: https://192.168.56.10  (user: admin; password printed at the end — keep it private)
```

## 2. Attack simulations and what Wazuh saw
Run from Kali (192.168.56.103) against the server (192.168.56.10):

| # | Attack | Command | Result |
|---|---|---|---|
| 1 | Service/port scan | `nmap -sV 192.168.56.10` | Found 22/ssh (OpenSSH 8.9p1) and 443/https (Wazuh dashboard) |
| 2 | SSH brute force (root) | `hydra -l root -P pw.txt ssh://192.168.56.10 -t 4` | 10 failed logins, 0 found |
| 3 | SSH brute force (admin) | `hydra -l admin -P pw.txt ssh://192.168.56.10 -t 4` | 10 failed logins, 0 found |

`pw.txt` is a small list of common passwords (123456, password, admin, qwerty, ...).

## 3. Alerts Wazuh generated
Counted from `/var/ossec/logs/alerts/alerts.json` after the attack:

| Rule ID | Level | Meaning | Count |
|---|---|---|---|
| 5710 | 5 | Attempt to log in with a non-existent user | 15 |
| 5760 | 5 | sshd: authentication failed | 9 |
| **5712** | **10** | **sshd: brute force trying to get access to the system** | **1** |

The level-10 brute-force alert (rule 5712) is the one a SOC analyst acts on.

## 4. Investigation (rule 5712)
```
Rule 5712, level 10
Description : sshd: brute force trying to get access to the system. Non existent user.
MITRE ATT&CK: T1110  (tactic: Credential Access, technique: Brute Force)
Source IP   : 192.168.56.103   (the Kali attacker)
Agent       : lab-server
```
- **What happened:** ~24 failed SSH logins from one IP in under a minute, across the users
  `root` and `admin` — classic password guessing.
- **Was it successful?** No rule 5715 (successful login) from 192.168.56.103 after the burst, so
  no account was compromised.
- **Response (what I'd do on a real host):**
  - Block the source IP: `sudo ufw deny from 192.168.56.103`
  - Disable SSH password auth: set `PasswordAuthentication no`, use keys only
  - Rate-limit SSH and confirm no new users or cron jobs were added
- **Verdict:** true positive — my own lab attack.

## 5. What I learned
- How a SIEM turns raw sshd log lines into ranked alerts, and how rules build up from a single
  failure (5710/5760) to a brute-force verdict (5712).
- Reading the MITRE ATT&CK mapping on an alert to classify the attacker's intent.
- The triage questions a SOC L1 asks: who, what, was it successful, and what's the response.

## Screenshots
In `../../wazuh-lab/` on the lab machine:
- `kali-nmap.png` — the service scan from Kali
- `kali-hydra.png` — the brute-force run from Kali
- `a2.png` — the rule 5712 alert with its MITRE T1110 mapping on the server

<!-- TODO (Kazi): add a dashboard screenshot — log in to https://192.168.56.10, open
     Threat Hunting, filter rule.id:5712, and screenshot the alert. That's the best visual for a CV. -->
