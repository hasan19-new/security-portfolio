#!/usr/bin/env python3
"""
SSH Brute-Force Detector
------------------------
Reads a Linux auth log (e.g. /var/log/auth.log), finds failed SSH logins,
and flags source IPs that fail too many times in a short window.

Detection maps to MITRE ATT&CK:
  T1110     Brute Force
  T1110.001 Password Guessing      (many failures, one or few usernames)
  T1110.003 Password Spraying      (failures spread across many usernames)
  T1078     Valid Accounts         (a success AFTER many failures = possible compromise)

Usage:
  python detector.py sample_logs/auth.log
  python detector.py /var/log/auth.log --threshold 5 --window 60 --json alerts.json
"""

import argparse
import json
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta

# Example lines this matches:
#   Dec  7 10:01:02 ubuntu sshd[1234]: Failed password for root from 10.0.0.5 port 50422 ssh2
#   Dec  7 10:01:02 ubuntu sshd[1234]: Failed password for invalid user admin from 10.0.0.5 port 50422 ssh2
#   Dec  7 10:05:00 ubuntu sshd[1240]: Accepted password for kazi from 10.0.0.5 port 50500 ssh2
TIMESTAMP = r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})"
FAILED = re.compile(TIMESTAMP + r".*sshd\[\d+\]: Failed password for (invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)")
ACCEPTED = re.compile(TIMESTAMP + r".*sshd\[\d+\]: Accepted \S+ for (?P<user>\S+) from (?P<ip>[\d.]+)")


def parse_time(ts: str, year: int) -> datetime:
    # auth.log has no year, so we supply one
    return datetime.strptime(f"{year} {' '.join(ts.split())}", "%Y %b %d %H:%M:%S")


def parse_log(path: str, year: int):
    """Return lists of (time, user, ip) for failed and accepted logins."""
    failed, accepted = [], []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            m = FAILED.search(line)
            if m:
                failed.append((parse_time(m["ts"], year), m["user"], m["ip"]))
                continue
            m = ACCEPTED.search(line)
            if m:
                accepted.append((parse_time(m["ts"], year), m["user"], m["ip"]))
    return failed, accepted


def detect(failed, accepted, threshold: int, window_seconds: int):
    """Sliding-window detection: >= threshold failures from one IP within the window."""
    by_ip = defaultdict(list)
    for t, user, ip in failed:
        by_ip[ip].append((t, user))

    window = timedelta(seconds=window_seconds)
    alerts = []
    for ip, events in by_ip.items():
        events.sort()
        start = 0
        for end in range(len(events)):
            while events[end][0] - events[start][0] > window:
                start += 1
            if end - start + 1 >= threshold:
                burst = events[start:end + 1]
                users = sorted({u for _, u in burst})
                technique = "T1110.003 Password Spraying" if len(users) >= 3 else "T1110.001 Password Guessing"
                first, last = burst[0][0], burst[-1][0]

                # Did this IP log in successfully after the burst?
                success = [(t, u) for t, u, a_ip in accepted if a_ip == ip and t >= first]
                alerts.append({
                    "source_ip": ip,
                    "failed_attempts": len(events),
                    "first_seen": first.isoformat(),
                    "last_seen": last.isoformat(),
                    "usernames_tried": users,
                    "mitre_technique": technique,
                    "severity": "CRITICAL" if success else "HIGH",
                    "success_after_failures": [f"{u} at {t.isoformat()}" for t, u in success],
                    "note": "Possible account compromise (MITRE T1078 Valid Accounts)" if success else "",
                })
                break  # one alert per IP is enough
    return sorted(alerts, key=lambda a: (a["severity"] != "CRITICAL", -a["failed_attempts"]))


def main(argv=None):
    p = argparse.ArgumentParser(description="Detect SSH brute-force attempts in a Linux auth log.")
    p.add_argument("logfile", help="path to auth.log")
    p.add_argument("--threshold", type=int, default=5, help="failures needed to alert (default 5)")
    p.add_argument("--window", type=int, default=60, help="time window in seconds (default 60)")
    p.add_argument("--year", type=int, default=datetime.now().year, help="year of the log entries")
    p.add_argument("--json", metavar="FILE", help="also write alerts to a JSON file")
    args = p.parse_args(argv)

    failed, accepted = parse_log(args.logfile, args.year)
    alerts = detect(failed, accepted, args.threshold, args.window)

    print(f"Parsed {len(failed)} failed and {len(accepted)} successful SSH logins.")
    if not alerts:
        print("No brute-force activity detected.")
    for a in alerts:
        print(f"\n[{a['severity']}] {a['source_ip']} - {a['failed_attempts']} failed logins")
        print(f"  Window   : {a['first_seen']} -> {a['last_seen']}")
        print(f"  Users    : {', '.join(a['usernames_tried'])}")
        print(f"  MITRE    : {a['mitre_technique']}")
        if a["success_after_failures"]:
            print(f"  SUCCESS  : {'; '.join(a['success_after_failures'])}  <-- {a['note']}")

    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(alerts, f, indent=2)
        print(f"\nAlerts written to {args.json}")
    return 1 if alerts else 0


if __name__ == "__main__":
    sys.exit(main())
