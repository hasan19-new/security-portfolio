# Wazuh SIEM Home Lab

<!-- Fill in every [ ] and add your own screenshots to screenshots/. Only publish what you actually did. -->

## Goal
Build a small SOC lab: collect logs from Linux hosts into a SIEM, attack them from Kali,
and investigate the alerts the way a SOC Level 1 analyst would.

## Lab setup
| Machine | OS | Role | IP (host-only) | RAM |
|---|---|---|---|---|
| wazuh-server | Ubuntu Server 22.04 | Wazuh manager + indexer + dashboard (all-in-one) | 192.168.56.10 | 4 GB |
| kali | Kali Linux 2025.3 | Attacker | 192.168.56.[ ] | 3 GB |
| metasploitable | Metasploitable 2 | Vulnerable target (isolated) | 192.168.56.[ ] | 512 MB |

Network: VirtualBox host-only `192.168.56.0/24`. Metasploitable has **no** bridged/NAT adapter.

## 1. Install Wazuh (all-in-one)
```bash
curl -sO https://packages.wazuh.com/4.x/wazuh-install.sh
sudo bash ./wazuh-install.sh -a
# Dashboard: https://192.168.56.10  (user: admin, password printed at the end — keep it private)
```

## 2. Onboard an agent
Dashboard → Agents → Deploy new agent → Linux/DEB → server address `192.168.56.10` → run the
generated commands on the endpoint, then `sudo systemctl enable --now wazuh-agent`.

## 3. Attack simulations and what Wazuh saw
| # | Attack (from Kali) | Command | Wazuh rule / alert | MITRE |
|---|---|---|---|---|
| 1 | SSH brute force | `hydra -l root -P /usr/share/wordlists/rockyou.txt ssh://192.168.56.10 -t 4` | 5710 / 5712 sshd brute force | T1110 |
| 2 | Port scan | `nmap -sS -sV 192.168.56.10` | [ ] | T1046 |
| 3 | New user created (persistence) | `sudo useradd backdoor` on the endpoint | 5902 new user added | T1136 |
| 4 | File integrity change | edit `/etc/passwd` or a watched file | 550/554 FIM | T1565 |

Screenshots: `screenshots/01-dashboard.png`, `02-bruteforce-alert.png`, ...

## 4. Investigation (example — write your own)
**Alert:** Rule 5712 "sshd: brute force trying to get access to the system", level 10
- **Source:** 192.168.56.[ ] (Kali) → **Target:** wazuh-server
- **What happened:** [ ] failed logins for `root` in [ ] seconds
- **Was it successful?** Checked for rule 5715 (successful login) from the same IP: [yes/no]
- **Response:** block source IP (`ufw deny from <ip>`), disable password auth (`PasswordAuthentication no`), confirm no new users / cron jobs
- **Verdict:** true positive — lab attack

## 5. What I learned
- [ ]
- [ ]
