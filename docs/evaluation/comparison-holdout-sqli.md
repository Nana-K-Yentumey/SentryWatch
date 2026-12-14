# SentryWatch and Suricata: holdout-sqli

Generated 2026-12-14 13:24 UTC. Method: `docs/COMPARISON.md`.

- **SentryWatch:** engine v2, 6 enabled content rules plus the behaviour detectors
- **Suricata:** version 8.0.8, ET Open rules downloaded 2026-12-14 (53,737 enabled; sids 2200073, 2200074, 2200075 left out), HOME_NET [172.28.0.20]

## Summary

| Measure | SentryWatch, strict | SentryWatch, any alert | Suricata, strict | Suricata, any alert |
|---|---|---|---|---|
| Attacks detected | 4 of 4 | 4 of 4 | 4 of 4 | 4 of 4 |
| Alerts | 3 | 3 | 22 | 22 |
| Alerts that point at a real attack | 3 (100%) | 3 (100%) | 6 (27%) | 13 (59%) |
| False-positive alerts | 0 | 0 | 16 | 9 |
| Median time to detect | 0.2 s | 0.2 s | 0.2 s | 0.2 s |

## Attack episodes

| # | Attack | ATT&CK | SentryWatch, strict | SentryWatch, any alert | Suricata, strict | Suricata, any alert |
|---|---|---|---|---|---|---|
| 1 | `sqlmap_error_and_time` | T1190 | yes, 1.3 s | yes, 1.3 s | yes, 1.2 s | yes, 1.2 s |
| 2 | `sqlmap_randomcase_charencode` | T1190 | yes, 0.2 s | yes, 0.2 s | yes, 0.2 s | yes, 0.2 s |
| 3 | `sqlmap_login_form` | T1190 | yes, 0.2 s | yes, 0.2 s | yes, 0.2 s | yes, 0.2 s |
| 4 | `sql_injection_manual_2` | T1190 | yes, 0.0 s | yes, 0.0 s | yes, 0.1 s | yes, 0.1 s |

## Rules that fired during each attack (any-alert score)

| Attack | SentryWatch | Suricata |
|---|---|---|
| `sqlmap_error_and_time` | Directory Traversal Attempt, SQL Injection Attempt, XSS Attempt Detection | ET SCAN Sqlmap SQL Injection Scan, ET WEB_SERVER /etc/passwd Detected in URI, ET WEB_SERVER ATTACKER SQLi - SELECT and Schema Columns M1, ET WEB_SERVER Attempt To Access MSSQL xp_cmdshell Stored Procedure Via URI, and 8 more |
| `sqlmap_randomcase_charencode` | Directory Traversal Attempt, SQL Injection Attempt, XSS Attempt Detection | ET WEB_SERVER /etc/passwd Detected in URI, ET WEB_SERVER Attempt To Access MSSQL xp_cmdshell Stored Procedure Via URI, ET WEB_SERVER Possible MySQL SQLi Attempt Information Schema Access, ET WEB_SERVER Possible SQL Injection Attempt UNION SELECT in HTTP URI, and 1 more |
| `sqlmap_login_form` | Directory Traversal Attempt, SQL Injection Attempt, XSS Attempt Detection | ET SCAN Sqlmap SQL Injection Scan, ET WEB_SERVER /etc/passwd Detected in URI, ET WEB_SERVER Attempt To Access MSSQL xp_cmdshell Stored Procedure Via URI, ET WEB_SERVER Possible MySQL SQLi Attempt Information Schema Access, and 3 more |
| `sql_injection_manual_2` | SQL Injection Attempt | ET WEB_SERVER SQL Injection Select Sleep Time Delay |

## False positives (any-alert score)

Suricata's severities 1, 2 and 3–4 are shown as high, medium and low.

**SentryWatch:** none.

**Suricata:** 9 (4 medium, 5 low severity).

| Rule | Source | Alerts |
|---|---|---|
| ET INFO POSSIBLE Web Crawl using Curl | 172.28.0.30 | 3 |
| GPL ICMP PING *NIX | 172.28.0.30 | 3 |
| SURICATA Applayer Wrong direction first Data | 172.28.0.20 | 2 |
| ET SCAN Potential SSH Scan | 172.28.0.30 | 1 |

## Speed (32,135 packets)

| Tool | Processing time | Throughput | Total run time |
|---|---|---|---|
| SentryWatch | 18.1 s | 1,771 packets/s | — |
| Suricata | 10.4 s | 3,088 packets/s | 153.8 s |

Suricata's processing time is its own figure, from engine start to stop; its total run time includes loading and compiling its rules in Docker. SentryWatch's is the replay alone. With recordings this small, fixed costs weigh heavily, so treat the throughput as rough.

**Scores:** *strict* counts an alert only if its rule declares the attack's ATT&CK technique; *any alert* counts any alert raised during the attack with the attacker as its source or destination.
