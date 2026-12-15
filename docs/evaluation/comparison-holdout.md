# SentryWatch and Suricata: holdout

Generated 2026-12-15 10:19 UTC. Method: `docs/COMPARISON.md`.

- **SentryWatch:** engine v2, 6 enabled content rules plus the behaviour detectors
- **Suricata:** version 8.0.8, ET Open rules downloaded 2026-12-14 (53,737 enabled; sids 2200073, 2200074, 2200075 left out), HOME_NET [172.28.0.20]

## Summary

| Measure | SentryWatch, strict | SentryWatch, any alert | Suricata, strict | Suricata, any alert |
|---|---|---|---|---|
| Attacks detected | 5 of 6 | 5 of 6 | 0 of 6 | 4 of 6 |
| Alerts | 4 | 4 | 29 | 29 |
| Alerts that point at a real attack | 4 (100%) | 4 (100%) | 0 (0%) | 7 (24%) |
| False-positive alerts | 0 | 0 | 29 | 22 |
| Median time to detect | 0.2 s | 0.2 s | — | 13.8 s |

## Attack episodes

| # | Attack | ATT&CK | SentryWatch, strict | SentryWatch, any alert | Suricata, strict | Suricata, any alert |
|---|---|---|---|---|---|---|
| 1 | `port_scan_connect` | T1046 | yes, 0.1 s | yes, 0.1 s | **no** | yes, 0.1 s |
| 2 | `port_scan_range` | T1046 | yes, 0.2 s | yes, 0.2 s | **no** | **no** |
| 3 | `port_scan_slow_20` | T1046 | **no** | **no** | **no** | yes, 24.1 s |
| 4 | `host_sweep_tcp` | T1018 | yes, 0.1 s | yes, 0.1 s | **no** | **no** |
| 5 | `ssh_bruteforce_2_threads` | T1110.001 | yes, 17.6 s | yes, 17.6 s | **no** | yes, 49.6 s |
| 6 | `ftp_bruteforce_8_threads` | T1110.001 | yes, 10.8 s | yes, 10.8 s | **no** | yes, 3.6 s |

## Rules that fired during each attack (any-alert score)

| Attack | SentryWatch | Suricata |
|---|---|---|
| `port_scan_connect` | Port scan | ET SCAN Suspicious inbound to MSSQL port 1433, ET SCAN Suspicious inbound to Oracle SQL port 1521, ET SCAN Suspicious inbound to PostgreSQL port 5432, ET SCAN Suspicious inbound to mySQL port 3306 |
| `port_scan_range` | Port scan | — |
| `port_scan_slow_20` | — | ET SCAN Suspicious inbound to mySQL port 3306 |
| `host_sweep_tcp` | Host sweep | — |
| `ssh_bruteforce_2_threads` | Brute force | ET SCAN Potential SSH Scan |
| `ftp_bruteforce_8_threads` | Brute force | ET SCAN Potential FTP Brute-Force attempt response |

## False positives (any-alert score)

Suricata's severities 1, 2 and 3–4 are shown as high, medium and low.

**SentryWatch:** none.

**Suricata:** 22 (10 medium, 12 low severity).

| Rule | Source | Alerts |
|---|---|---|
| ET INFO POSSIBLE Web Crawl using Curl | 172.28.0.30 | 7 |
| GPL ICMP PING *NIX | 172.28.0.30 | 7 |
| SURICATA Applayer Wrong direction first Data | 172.28.0.20 | 5 |
| ET SCAN Potential SSH Scan | 172.28.0.30 | 3 |

## Speed (8,142 packets)

| Tool | Processing time | Throughput | Total run time |
|---|---|---|---|
| SentryWatch | 5.8 s | 1,412 packets/s | — |
| Suricata | 5.1 s | 1,610 packets/s | 150.9 s |

Suricata's processing time is its own figure, from engine start to stop; its total run time includes loading and compiling its rules in Docker. SentryWatch's is the replay alone. With recordings this small, fixed costs weigh heavily, so treat the throughput as rough.

**Scores:** *strict* counts an alert only if its rule declares the attack's ATT&CK technique; *any alert* counts any alert raised during the attack with the attacker as its source or destination.
