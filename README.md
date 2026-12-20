# SmileCare Dental Clinic – Task 2: Detection Rules and False-Alarm Tuning

Turns the Task 1 findings (failed logins, new IPs, suspicious requests) into three named, repeatable detection rules, then tunes them so normal clinic traffic stays quiet. All names and IPs are fake.

## Files
| File | Purpose |
|---|---|
| `gen_logs.py` | Generates `logs/attack_sample.log`, `logs/normal_traffic.log`, `known_ips.txt` (seeded, repeatable) |
| `detect.py` | Runs the three rules. `--profile initial` = first-guess thresholds, `--profile tuned` = final |
| `logs/` | Attack sample (hidden inside normal traffic) and a normal-only log |
| `results/` | Saved run output before and after tuning |

## How to run
```bash
python3 gen_logs.py
python3 detect.py logs/attack_sample.log --profile tuned    # alerts only on the attack
python3 detect.py logs/normal_traffic.log --profile tuned   # 0 alerts
python3 detect.py logs/normal_traffic.log --profile initial # shows the false alarms
```
Log format: `TIME auth FAILED|SUCCESS user=.. ip=..` and `TIME web METHOD /path STATUS ip=..`

## Rules, thresholds and tuning
| Rule | Initial threshold | False positives on normal traffic (initial) | Tuning decision | Final threshold | Normal alerts after | Attack caught? |
|---|---|---|---|---|---|---|
| **R1_REPEATED_FAILED_LOGINS** – many failed logins from one IP | 3 failures from one IP, any time in the day | 1 – shared reception PC (192.168.1.20): 3 typos spread over the morning | Add a time window: brute force is fast, typos are hours apart | **5 failures within 5 minutes** per IP | 0 | Yes – 203.0.113.9, 12 failures in ~90 s |
| **R2_LOGIN_FROM_NEW_IP** – successful login from an IP not in the user's known list | Any unseen IP | 2 – dr_patel on the clinic VPN (10.8.0.14, 10.8.0.77); VPN addresses change each session | Treat the clinic VPN pool as trusted | **Alert on new IP unless in 10.8.0.0/24** | 0 | Yes – `billing` logged in from 203.0.113.9 after the failures |
| **R3_SUSPICIOUS_WEB_REQUEST** – attack strings in URLs, or a burst of 404s | Words `admin`, `login`, `../`, `select`, `script`; 3×404 in 5 min | 11 – `/login` (normal portal page), `/admin/schedule` and `/admin/reports` (staff), 3 missing images from one visitor | Use specific attack patterns (`/wp-admin`, `/phpmyadmin`, `/.env`, `../`, `/etc/passwd`, `union select`, `<script`, `/backup.zip`); raise 404 rule to a scan-like burst | **Specific patterns; 10×404 within 60 s** | 0 | Yes – 203.0.113.50 (7 pattern alerts + 1 scan burst) |

### Results summary
| Run | Alerts on attack sample | Alerts on normal traffic |
|---|---|---|
| Initial thresholds | 22 (7 real attack alerts + 15 false alarms) | **15 false alarms** |
| Tuned thresholds | **10 – all from the two attacking IPs** | **0** |

The initial attack-sample run has extra alerts because the normal traffic inside it also triggers the loose rules. After tuning, only 203.0.113.9 and 203.0.113.50 appear.

## Cross-check with grep/awk
```bash
grep " auth FAILED" logs/attack_sample.log | awk '{print $5}' | sort | uniq -c | sort -rn
```
Shows ip=203.0.113.9 with 12 failures at the top, matching R1 (`results/awk_failed_per_ip.txt`).

## Limits and what I'd do next
- Allowlisting the VPN range means an attacker with VPN access would not trigger R2; pair it with R1 and MFA.
- R3 patterns can be evaded by encoding; production use needs a WAF or URL-decoding first.
- Thresholds were tuned on one generated normal day; re-test on real clinic logs.