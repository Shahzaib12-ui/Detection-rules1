#!/usr/bin/env python3
"""SmileCare Dental Clinic - simple detection rules.
Usage: python3 detect.py <logfile> [--profile initial|tuned]
Profiles hold the thresholds: 'initial' = first guess, 'tuned' = after testing on normal traffic.
"""
import re, sys
from collections import defaultdict, deque
from datetime import datetime

PROFILES = {
    "initial": {
        "R1_fail_threshold": 3, "R1_window_sec": 24 * 3600,
        "R2_trusted_prefixes": [],
        "R3_patterns": ["admin", "login", "../", "select", "script"],
        "R3_404_threshold": 3, "R3_404_window_sec": 300,
    },
    "tuned": {
        "R1_fail_threshold": 5, "R1_window_sec": 300,
        "R2_trusted_prefixes": ["10.8.0."],          # clinic VPN pool
        "R3_patterns": ["/wp-admin", "/phpmyadmin", "/.env", "../", "/etc/passwd",
                        "union+select", "union select", "<script", "/backup.zip"],
        "R3_404_threshold": 10, "R3_404_window_sec": 60,
    },
}

AUTH = re.compile(r"^(\S+) auth (FAILED|SUCCESS) user=(\S+) ip=(\S+)")
WEB = re.compile(r"^(\S+) web (\S+) (\S+) (\d{3}) ip=(\S+)")

def load_known(path="known_ips.txt"):
    known = defaultdict(set)
    try:
        for line in open(path):
            if line.strip() and not line.startswith("#"):
                u, ip = line.split()
                known[u].add(ip)
    except FileNotFoundError:
        pass
    return known

def main():
    args = sys.argv[1:]
    if not args:
        sys.exit(__doc__)
    logfile = args[0]
    profile = "tuned"
    if "--profile" in args:
        profile = args[args.index("--profile") + 1]
    cfg = PROFILES[profile]
    known = load_known()
    alerts = []
    fails = defaultdict(deque)       # ip -> times of failures
    r1_done, r2_done = set(), set()
    e404 = defaultdict(deque)
    r3_404_done, r3_pat_done = set(), set()

    for line in open(logfile):
        m = AUTH.match(line)
        if m:
            t = datetime.fromisoformat(m[1]); status, user, ip = m[2], m[3], m[4]
            if status == "FAILED":
                q = fails[ip]; q.append(t)
                while (t - q[0]).total_seconds() > cfg["R1_window_sec"]:
                    q.popleft()
                if len(q) >= cfg["R1_fail_threshold"] and ip not in r1_done:
                    r1_done.add(ip)
                    alerts.append((m[1], "R1_REPEATED_FAILED_LOGINS", ip,
                                   f"{len(q)} failures within {cfg['R1_window_sec']//60} min (user {user})"))
            else:  # SUCCESS
                trusted = any(ip.startswith(p) for p in cfg["R2_trusted_prefixes"])
                if ip not in known[user] and not trusted and (user, ip) not in r2_done:
                    r2_done.add((user, ip))
                    alerts.append((m[1], "R2_LOGIN_FROM_NEW_IP", ip, f"user {user} logged in from an IP never seen for them"))
            continue
        m = WEB.match(line)
        if m:
            t = datetime.fromisoformat(m[1]); path, status, ip = m[3], m[4], m[5]
            low = path.lower()
            hit = next((p for p in cfg["R3_patterns"] if p in low), None)
            if hit and (ip, hit) not in r3_pat_done:
                r3_pat_done.add((ip, hit))
                alerts.append((m[1], "R3_SUSPICIOUS_WEB_REQUEST", ip, f"pattern '{hit}' in {path}"))
            if status == "404":
                q = e404[ip]; q.append(t)
                while (t - q[0]).total_seconds() > cfg["R3_404_window_sec"]:
                    q.popleft()
                if len(q) >= cfg["R3_404_threshold"] and ip not in r3_404_done:
                    r3_404_done.add(ip)
                    alerts.append((m[1], "R3_404_SCAN_BURST", ip, f"{len(q)} not-found requests in {cfg['R3_404_window_sec']}s"))

    print(f"== profile={profile} log={logfile} ==")
    for a in alerts:
        print(f"ALERT {a[0]} {a[1]} ip={a[2]} - {a[3]}")
    print(f"-- {len(alerts)} alert(s)")

main()