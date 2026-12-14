# SentryWatch and Suricata: spoofing

Generated 2026-12-14 13:24 UTC. Method: `docs/COMPARISON.md`.

- **SentryWatch:** engine v2, 6 enabled content rules plus the behaviour detectors
- **Suricata:** version 8.0.8, ET Open rules downloaded 2026-12-14 (53,737 enabled; sids 2200073, 2200074, 2200075 left out), HOME_NET [172.28.0.20]

## Summary

| Measure | SentryWatch, strict | SentryWatch, any alert | Suricata, strict | Suricata, any alert |
|---|---|---|---|---|
| Attacks detected | 3 of 3 | 3 of 3 | 0 of 3 | 2 of 3 |
| Alerts | 5 | 5 | 22 | 22 |
| Alerts that point at a real attack | 3 (60%) | 3 (60%) | 0 (0%) | 5 (23%) |
| False-positive alerts | 2 | 2 | 22 | 17 |
| Median time to detect | 0.2 s | 0.2 s | — | 3.5 s |

## Attack episodes

| # | Attack | ATT&CK | SentryWatch, strict | SentryWatch, any alert | Suricata, strict | Suricata, any alert |
|---|---|---|---|---|---|---|
| 1 | `decoy_scan` | T1046 | yes, 0.2 s | yes, 0.2 s | **no** | yes, 0.2 s |
| 2 | `sql_injection_after_decoys` | T1190 | yes, 0.0 s | yes, 0.0 s | **no** | **no** |
| 3 | `ftp_bruteforce_after_decoys` | T1110.001 | yes, 20.5 s | yes, 20.5 s | **no** | yes, 6.8 s |

## Rules that fired during each attack (any-alert score)

| Attack | SentryWatch | Suricata |
|---|---|---|
| `decoy_scan` | Port scan | ET SCAN Suspicious inbound to MSSQL port 1433, ET SCAN Suspicious inbound to Oracle SQL port 1521, ET SCAN Suspicious inbound to PostgreSQL port 5432, ET SCAN Suspicious inbound to mySQL port 3306 |
| `sql_injection_after_decoys` | SQL Injection Attempt | — |
| `ftp_bruteforce_after_decoys` | Brute force | ET SCAN Potential FTP Brute-Force attempt response |

## False positives (any-alert score)

Suricata's severities 1, 2 and 3–4 are shown as high, medium and low.

**SentryWatch:** 2 (2 medium severity).

| Rule | Source | Alerts |
|---|---|---|
| Port scan | 172.28.0.30 | 1 |
| Port scan | 172.28.0.40 | 1 |

**Suricata:** 17 (12 medium, 5 low severity).

| Rule | Source | Alerts |
|---|---|---|
| ET INFO POSSIBLE Web Crawl using Curl | 172.28.0.30 | 3 |
| GPL ICMP PING *NIX | 172.28.0.30 | 3 |
| SURICATA Applayer Wrong direction first Data | 172.28.0.20 | 2 |
| ET SCAN Suspicious inbound to mySQL port 3306 | 172.28.0.30 | 1 |
| ET SCAN Suspicious inbound to mySQL port 3306 | 172.28.0.40 | 1 |
| ET SCAN Suspicious inbound to Oracle SQL port 1521 | 172.28.0.30 | 1 |
| ET SCAN Suspicious inbound to Oracle SQL port 1521 | 172.28.0.40 | 1 |
| ET SCAN Suspicious inbound to MSSQL port 1433 | 172.28.0.30 | 1 |

And 4 more rule and source pairs.

## Speed (2,664 packets)

| Tool | Processing time | Throughput | Total run time |
|---|---|---|---|
| SentryWatch | 1.4 s | 1,895 packets/s | — |
| Suricata | 0.7 s | 3,935 packets/s | 156.0 s |

Suricata's processing time is its own figure, from engine start to stop; its total run time includes loading and compiling its rules in Docker. SentryWatch's is the replay alone. With recordings this small, fixed costs weigh heavily, so treat the throughput as rough.

**Scores:** *strict* counts an alert only if its rule declares the attack's ATT&CK technique; *any alert* counts any alert raised during the attack with the attacker as its source or destination.
