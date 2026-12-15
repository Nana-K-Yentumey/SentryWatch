# SentryWatch and Suricata: holdout-ssh

Generated 2026-12-15 10:19 UTC. Method: `docs/COMPARISON.md`.

- **SentryWatch:** engine v2, 6 enabled content rules plus the behaviour detectors
- **Suricata:** version 8.0.8, ET Open rules downloaded 2026-12-14 (53,737 enabled; sids 2200073, 2200074, 2200075 left out), HOME_NET [172.28.0.20]

## Summary

| Measure | SentryWatch, strict | SentryWatch, any alert | Suricata, strict | Suricata, any alert |
|---|---|---|---|---|
| Attacks detected | 4 of 4 | 4 of 4 | 0 of 4 | 1 of 4 |
| Alerts | 5 | 5 | 37 | 37 |
| Alerts that point at a real attack | 5 (100%) | 5 (100%) | 0 (0%) | 2 (5%) |
| False-positive alerts | 0 | 0 | 37 | 35 |
| Median time to detect | 14.8 s | 14.8 s | — | 0.4 s |

## Attack episodes

| # | Attack | ATT&CK | SentryWatch, strict | SentryWatch, any alert | Suricata, strict | Suricata, any alert |
|---|---|---|---|---|---|---|
| 1 | `ssh_bruteforce_1_thread` | T1110.001 | yes, 64.3 s | yes, 64.3 s | **no** | **no** |
| 2 | `ssh_password_spray` | T1110.003 | yes, 0.4 s | yes, 0.4 s | **no** | yes, 0.4 s |
| 3 | `ssh_guessing_openssh_client` | T1110.001 | yes, 24.7 s | yes, 24.7 s | **no** | **no** |
| 4 | `ssh_bruteforce_slow` | T1110.001 | yes, 4.9 s | yes, 4.9 s | **no** | **no** |

## Rules that fired during each attack (any-alert score)

| Attack | SentryWatch | Suricata |
|---|---|---|
| `ssh_bruteforce_1_thread` | Brute force | — |
| `ssh_password_spray` | Brute force | ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack, ET SCAN Potential SSH Scan |
| `ssh_guessing_openssh_client` | Brute force | — |
| `ssh_bruteforce_slow` | Brute force | — |

## False positives (any-alert score)

Suricata's severities 1, 2 and 3–4 are shown as high, medium and low.

**SentryWatch:** none.

**Suricata:** 35 (17 medium, 18 low severity).

| Rule | Source | Alerts |
|---|---|---|
| ET INFO POSSIBLE Web Crawl using Curl | 172.28.0.30 | 11 |
| GPL ICMP PING *NIX | 172.28.0.30 | 11 |
| SURICATA Applayer Wrong direction first Data | 172.28.0.20 | 7 |
| ET SCAN Potential SSH Scan | 172.28.0.30 | 6 |

## Speed (5,864 packets)

| Tool | Processing time | Throughput | Total run time |
|---|---|---|---|
| SentryWatch | 5.3 s | 1,117 packets/s | — |
| Suricata | 0.6 s | 9,063 packets/s | 126.2 s |

Suricata's processing time is its own figure, from engine start to stop; its total run time includes loading and compiling its rules in Docker. SentryWatch's is the replay alone. With recordings this small, fixed costs weigh heavily, so treat the throughput as rough.

**Scores:** *strict* counts an alert only if its rule declares the attack's ATT&CK technique; *any alert* counts any alert raised during the attack with the attacker as its source or destination.
