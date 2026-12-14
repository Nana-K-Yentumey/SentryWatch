# SentryWatch and Suricata: holdout-web

Generated 2026-12-14 13:23 UTC. Method: `docs/COMPARISON.md`.

- **SentryWatch:** engine v2, 6 enabled content rules plus the behaviour detectors
- **Suricata:** version 8.0.8, ET Open rules downloaded 2026-12-14 (53,737 enabled; sids 2200073, 2200074, 2200075 left out), HOME_NET [172.28.0.20]

## Summary

| Measure | SentryWatch, strict | SentryWatch, any alert | Suricata, strict | Suricata, any alert |
|---|---|---|---|---|
| Attacks detected | 5 of 5 | 5 of 5 | 1 of 5 | 4 of 5 |
| Alerts | 4 | 4 | 19 | 19 |
| Alerts that point at a real attack | 4 (100%) | 4 (100%) | 3 (16%) | 10 (53%) |
| False-positive alerts | 0 | 0 | 16 | 9 |
| Median time to detect | 0.0 s | 0.0 s | 0.5 s | 0.0 s |

## Attack episodes

| # | Attack | ATT&CK | SentryWatch, strict | SentryWatch, any alert | Suricata, strict | Suricata, any alert |
|---|---|---|---|---|---|---|
| 1 | `sql_injection_tampered` | T1190 | yes, 0.5 s | yes, 0.5 s | yes, 0.5 s | yes, 0.5 s |
| 2 | `sql_injection_manual` | T1190 | yes, 0.0 s | yes, 0.0 s | **no** | **no** |
| 3 | `xss_variants` | T1190 | yes, 0.0 s | yes, 0.0 s | **no** | yes, 0.0 s |
| 4 | `directory_traversal_variants` | T1190 | yes, 0.0 s | yes, 0.0 s | **no** | yes, 0.0 s |
| 5 | `command_injection_variants` | T1190, T1059.004 | yes, 0.0 s | yes, 0.0 s | **no** | yes, 0.0 s |

## Rules that fired during each attack (any-alert score)

| Attack | SentryWatch | Suricata |
|---|---|---|
| `sql_injection_tampered` | Directory Traversal Attempt, SQL Injection Attempt, XSS Attempt Detection | ET SCAN Sqlmap SQL Injection Scan, ET WEB_SERVER /etc/passwd Detected in URI, ET WEB_SERVER Attempt To Access MSSQL xp_cmdshell Stored Procedure Via URI, ET WEB_SERVER Possible MySQL SQLi Attempt Information Schema Access, and 3 more |
| `sql_injection_manual` | SQL Injection Attempt | — |
| `xss_variants` | XSS Attempt Detection | ET WEB_SERVER Script tag in URI Possible Cross Site Scripting Attempt |
| `directory_traversal_variants` | Directory Traversal Attempt | ET INFO POSSIBLE Web Crawl using Curl, ET WEB_SERVER /etc/passwd Detected in URI, ET WEB_SERVER Double Encoded Characters in URI (../), ET WEB_SPECIFIC_APPS Possible Oracle WebLogic RCE Fuzzing Inbound M2 |
| `command_injection_variants` | Directory Traversal Attempt, Shell Command Injection | ET WEB_SERVER /etc/passwd Detected in URI |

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

## Speed (3,186 packets)

| Tool | Processing time | Throughput | Total run time |
|---|---|---|---|
| SentryWatch | 1.6 s | 1,932 packets/s | — |
| Suricata | 0.9 s | 3,548 packets/s | 129.2 s |

Suricata's processing time is its own figure, from engine start to stop; its total run time includes loading and compiling its rules in Docker. SentryWatch's is the replay alone. With recordings this small, fixed costs weigh heavily, so treat the throughput as rough.

**Scores:** *strict* counts an alert only if its rule declares the attack's ATT&CK technique; *any alert* counts any alert raised during the attack with the attacker as its source or destination.
