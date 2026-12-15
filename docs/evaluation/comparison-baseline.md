# SentryWatch and Suricata: baseline

Generated 2026-12-15 10:18 UTC. Method: `docs/COMPARISON.md`.

- **SentryWatch:** engine v2, 6 enabled content rules plus the behaviour detectors
- **Suricata:** version 8.0.8, ET Open rules downloaded 2026-12-14 (53,737 enabled; sids 2200073, 2200074, 2200075 left out), HOME_NET [172.28.0.20]

## Summary

| Measure | SentryWatch, strict | SentryWatch, any alert | Suricata, strict | Suricata, any alert |
|---|---|---|---|---|
| Attacks detected | 10 of 12 | 10 of 12 | 1 of 12 | 9 of 12 |
| Alerts | 10 | 10 | 54 | 54 |
| Alerts that point at a real attack | 10 (100%) | 10 (100%) | 2 (4%) | 23 (43%) |
| False-positive alerts | 0 | 0 | 52 | 31 |
| Median time to detect | 0.1 s | 0.1 s | 0.7 s | 0.6 s |

## Attack episodes

| # | Attack | ATT&CK | SentryWatch, strict | SentryWatch, any alert | Suricata, strict | Suricata, any alert |
|---|---|---|---|---|---|---|
| 1 | `port_scan_fast` | T1046 | yes, 0.2 s | yes, 0.2 s | **no** | yes, 0.2 s |
| 2 | `service_scan` | T1046 | yes, 26.7 s | yes, 26.7 s | **no** | yes, 6.6 s |
| 3 | `port_scan_slow` | T1046 | **no** | **no** | **no** | yes, 12.9 s |
| 4 | `host_sweep_icmp` | T1018 | yes, 0.0 s | yes, 0.0 s | **no** | **no** |
| 5 | `host_sweep_arp` | T1018 | yes, 0.1 s | yes, 0.1 s | **no** | **no** |
| 6 | `ssh_bruteforce` | T1110.001 | yes, 11.2 s | yes, 11.2 s | **no** | yes, 0.6 s |
| 7 | `ftp_bruteforce` | T1110.001 | yes, 19.9 s | yes, 19.9 s | **no** | yes, 6.3 s |
| 8 | `web_login_bruteforce` | T1110.001 | **no** | **no** | **no** | **no** |
| 9 | `sql_injection` | T1190 | yes, 0.8 s | yes, 0.8 s | yes, 0.7 s | yes, 0.7 s |
| 10 | `xss` | T1190 | yes, 0.0 s | yes, 0.0 s | **no** | yes, 0.0 s |
| 11 | `directory_traversal` | T1190 | yes, 0.0 s | yes, 0.0 s | **no** | yes, 0.0 s |
| 12 | `command_injection` | T1190, T1059.004 | yes, 0.0 s | yes, 0.0 s | **no** | yes, 0.0 s |

## Rules that fired during each attack (any-alert score)

| Attack | SentryWatch | Suricata |
|---|---|---|
| `port_scan_fast` | Port scan | ET SCAN Potential VNC Scan 5800-5820, ET SCAN Suspicious inbound to MSSQL port 1433, ET SCAN Suspicious inbound to Oracle SQL port 1521, ET SCAN Suspicious inbound to PostgreSQL port 5432, and 1 more |
| `service_scan` | Nmap Service Detection | ET SCAN MS Terminal Server Traffic on Non-standard Port, ET SCAN Nmap Scripting Engine User-Agent Detected (Nmap Scripting Engine), SURICATA Applayer Detect protocol only one direction, SURICATA TLS invalid record type |
| `port_scan_slow` | — | ET SCAN MS Terminal Server Traffic on Non-standard Port |
| `host_sweep_icmp` | Host sweep | — |
| `host_sweep_arp` | Host sweep | — |
| `ssh_bruteforce` | Brute force | ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack, ET SCAN Potential SSH Scan |
| `ftp_bruteforce` | Brute force | ET SCAN Potential FTP Brute-Force attempt response |
| `web_login_bruteforce` | — | — |
| `sql_injection` | Directory Traversal Attempt, SQL Injection Attempt, XSS Attempt Detection | ET SCAN Sqlmap SQL Injection Scan, ET WEB_SERVER /etc/passwd Detected in URI, ET WEB_SERVER Attempt To Access MSSQL xp_cmdshell Stored Procedure Via URI, ET WEB_SERVER Possible MySQL SQLi Attempt Information Schema Access, and 2 more |
| `xss` | XSS Attempt Detection | ET WEB_SERVER Script tag in URI Possible Cross Site Scripting Attempt |
| `directory_traversal` | Directory Traversal Attempt | ET WEB_SERVER /etc/passwd Detected in URI, ET WEB_SERVER /etc/shadow Detected in URI |
| `command_injection` | Directory Traversal Attempt, Shell Command Injection | ET INFO POSSIBLE Web Crawl using Curl, ET WEB_SERVER /etc/passwd Detected in URI, ET WEB_SERVER Possible bash shell piped to dev tcp Inbound to WebServer M1 |

## False positives (any-alert score)

Suricata's severities 1, 2 and 3–4 are shown as high, medium and low.

**SentryWatch:** none.

**Suricata:** 31 (15 medium, 16 low severity).

| Rule | Source | Alerts |
|---|---|---|
| ET INFO POSSIBLE Web Crawl using Curl | 172.28.0.30 | 10 |
| GPL ICMP PING *NIX | 172.28.0.30 | 10 |
| SURICATA Applayer Wrong direction first Data | 172.28.0.20 | 6 |
| ET SCAN Potential SSH Scan | 172.28.0.30 | 5 |

## Speed (9,017 packets)

| Tool | Processing time | Throughput | Total run time |
|---|---|---|---|
| SentryWatch | 7.2 s | 1,256 packets/s | — |
| Suricata | 6.2 s | 1,459 packets/s | 111.5 s |

Suricata's processing time is its own figure, from engine start to stop; its total run time includes loading and compiling its rules in Docker. SentryWatch's is the replay alone. With recordings this small, fixed costs weigh heavily, so treat the throughput as rough.

**Scores:** *strict* counts an alert only if its rule declares the attack's ATT&CK technique; *any alert* counts any alert raised during the attack with the attacker as its source or destination.
