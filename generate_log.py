#!/usr/bin/env python3
"""Generate sample logs for SmileCare Dental Clinic (all names/IPs are fake).
Log format:  <ISO time> auth FAILED|SUCCESS user=<u> ip=<ip>
             <ISO time> web <METHOD> <path> <status> ip=<ip>
Creates: logs/attack_sample.log, logs/normal_traffic.log, known_ips.txt
"""
import os
import random
from datetime import datetime, timedelta

os.makedirs("logs", exist_ok=True)
os.makedirs("results", exist_ok=True)

random.seed(42)
STAFF = {  # user -> usual office IP
    "reception1": "192.168.1.20", "reception2": "192.168.1.20",
    "dr_patel": "192.168.1.31", "dr_khan": "192.168.1.32",
    "nurse_ali": "192.168.1.41", "billing": "192.168.1.50",
}

def ts(day, h, m, s=0):
    return datetime(2026, 12, day, h, m, s)

def fmt(t, rest):
    return f"{t.strftime('%Y-%m-%dT%H:%M:%S')} {rest}"

def build_normal(day):
    ev = []
    # normal logins during working hours
    for user, ip in STAFF.items():
        for _ in range(2):
            t = ts(day, random.randint(8, 16), random.randint(0, 59), random.randint(0, 59))
            ev.append((t, f"auth SUCCESS user={user} ip={ip}"))
    # shared reception PC: three typos by different users spread over the morning
    for h, u in [(8, "reception1"), (9, "reception2"), (10, "reception1")]:
        t = ts(day, h, random.randint(0, 40))
        ev.append((t, f"auth FAILED user={u} ip=192.168.1.20"))
        ev.append((t + timedelta(seconds=15), f"auth SUCCESS user={u} ip=192.168.1.20"))
    # doctor working from home over the clinic VPN (VPN address changes every session)
    for h, last in [(19, 14), (21, 77)]:
        ev.append((ts(day, h, 5), f"auth SUCCESS user=dr_patel ip=10.8.0.{last}"))
    # patient portal traffic
    paths = ["/", "/appointments", "/services", "/contact", "/login", "/static/logo.png", "/static/app.css"]
    for i in range(60):
        ip = f"198.51.100.{random.randint(100, 180)}"
        t = ts(day, random.randint(8, 20), random.randint(0, 59), random.randint(0, 59))
        ev.append((t, f"web GET {random.choice(paths)} 200 ip={ip}"))
    # missing favicon/images: three quick 404s from one visitor (harmless)
    t = ts(day, 11, 2, 10)
    for i, p in enumerate(["/favicon.ico", "/static/old-banner.jpg", "/apple-touch-icon.png"]):
        ev.append((t + timedelta(seconds=i * 4), f"web GET {p} 404 ip=198.51.100.150"))
    # staff using the internal admin schedule page (legit)
    for h in (8, 13):
        ev.append((ts(day, h, 30), "web GET /admin/schedule 200 ip=192.168.1.31"))
        ev.append((ts(day, h, 31), "web GET /admin/reports 200 ip=192.168.1.50"))
    return ev

def build_attack(day):
    ev = build_normal(day)  # attack hides inside ordinary traffic
    # 1) brute force from 203.0.113.9 then success on a real account
    t = ts(day, 2, 14, 0)
    for i in range(12):
        ev.append((t + timedelta(seconds=i * 8), "auth FAILED user=billing ip=203.0.113.9"))
    ev.append((t + timedelta(seconds=105), "auth SUCCESS user=billing ip=203.0.113.9"))
    # 2) web scanner / injection attempts from 203.0.113.50
    t = ts(day, 3, 40, 0)
    probes = ["/wp-admin", "/phpmyadmin", "/.env", "/backup.zip", "/../../etc/passwd",
              "/search?q=1'+UNION+SELECT+password+FROM+users--", "/contact?name=<script>alert(1)</script>"]
    for i in range(30):
        p = probes[i % len(probes)] if i < 14 else f"/admin{i}.php"
        ev.append((t + timedelta(seconds=i * 2), f"web GET {p} 404 ip=203.0.113.50"))
    return ev

def write(path, ev):
    with open(path, "w") as f:
        for t, rest in sorted(ev, key=lambda x: x[0]):
            f.write(fmt(t, rest) + "\n")

write("logs/normal_traffic.log", build_normal(2))
write("logs/attack_sample.log", build_attack(1))

with open("known_ips.txt", "w") as f:
    f.write("# user known_ip  (baseline of usual office IPs)\n")
    for u, ip in STAFF.items():
        f.write(f"{u} {ip}\n")

print("Generated logs/attack_sample.log, logs/normal_traffic.log, known_ips.txt")
