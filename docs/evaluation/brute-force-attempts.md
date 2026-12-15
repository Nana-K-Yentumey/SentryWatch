# Detection evaluation: baseline

Generated 2026-12-15 11:22 UTC. Engine: v2, behaviour detectors and the content rules they don't replace, 6 enabled content rules.

## Summary

| Measure | Result |
|---|---|
| Attack episodes detected (recall) | 10 of 12 (83%) |
| Alerts raised | 10 |
| Alerts that point at a real attack (precision) | 10 of 10 (100%) |
| False-positive alerts | 0 |
| Median time to detect | 0.1 s |
| Web attack requests caught | 55 of 146 (38%) |
| Packets replayed | 9,017 (9,017 IP or ARP) |
| Per-packet detections | 65 |
| Replay throughput | 1,438 packets/s |

## Attack episodes

| # | Attack | ATT&CK | Evasion | Detected | Time to detect | Requests caught | Detected by |
|---|---|---|---|---|---|---|---|
| 1 | `port_scan_fast` | T1046 | — | yes | 0.2 s | — | Port scan |
| 2 | `service_scan` | T1046 | — | yes | 26.7 s | 4 of 10 (40%) | Nmap Service Detection |
| 3 | `port_scan_slow` | T1046 | low and slow: stays under per-second rate thresholds | **no** | — | — | — |
| 4 | `host_sweep_icmp` | T1018 | — | yes | 0.0 s | — | Host sweep |
| 5 | `host_sweep_arp` | T1018 | ARP only: no IP packets for an IP-based IDS to inspect | yes | 0.1 s | — | Host sweep |
| 6 | `ssh_bruteforce` | T1110.001 | — | yes | 11.2 s | — | Brute force |
| 7 | `ftp_bruteforce` | T1110.001 | — | yes | 19.9 s | — | Brute force |
| 8 | `web_login_bruteforce` | T1110.001 | — | **no** | — | 0 of 80 (0%) | — |
| 9 | `sql_injection` | T1190 | — | yes | 0.8 s | 40 of 45 (89%) | Directory Traversal Attempt, SQL Injection Attempt, XSS Attempt Detection |
| 10 | `xss` | T1190 | — | yes | 0.0 s | 4 of 4 (100%) | XSS Attempt Detection |
| 11 | `directory_traversal` | T1190 | — | yes | 0.0 s | 3 of 3 (100%) | Directory Traversal Attempt |
| 12 | `command_injection` | T1190, T1059.004 | — | yes | 0.0 s | 4 of 4 (100%) | Directory Traversal Attempt, Shell Command Injection |

## Alerts by rule

| Rule | Scored as | Alerts | True positive | False positive |
|---|---|---|---|---|
| Nmap Service Detection | T1046 | 2 | 2 | 0 |
| Brute force | T1110.001 | 2 | 2 | 0 |
| Port scan | T1046 | 1 | 1 | 0 |
| Host sweep | T1018 | 1 | 1 | 0 |
| SQL Injection Attempt | T1190 | 1 | 1 | 0 |
| XSS Attempt Detection | T1190 | 1 | 1 | 0 |
| Directory Traversal Attempt | T1190 | 1 | 1 | 0 |
| Shell Command Injection | T1190, T1059.004 | 1 | 1 | 0 |

## False positives by reason

None.

## Response simulation

What automatic blocking would have done if switched on, with minimum severity high and established connections only (see `docs/RESPONSE.md`). Only gateway hosts are protected, as the lab sensor sits on the bridge.

**Hosts other than the attacker that would be blocked: 0**

| Address | Role | Blocked at (UTC) | Because of |
|---|---|---|---|
| 172.28.0.10 | attacker | 20:55:16 | Brute force |

| Decision per detection | Count |
|---|---|
| skipped: already blocked | 55 |
| skipped: below the minimum severity | 9 |
| block | 1 |

## Method

- **Replay:** every packet in the recording goes through the rules, in capture order, timed by its capture time.
- **Alerts:** detections are folded into alerts as the live engine does: same rule, source and destination, within 60 s of the alert's previous packet.
- **True positive:** an alert with a detection from the attack's source, between 1 s before the attack started and 5 s after it ended, from a rule or detector that declares one of the attack's ATT&CK techniques (sub-techniques match their parent). Rules that declare none never count as detecting an attack.
- **False positive:** every other alert, including alerts on attack traffic from a rule meant for a different technique.
- **Detected:** an attack with a true-positive alert that the same rule also raises when the attack's time window is replayed alone, through a fresh engine with no history. A detection resting on an earlier attack's traffic doesn't count. Time to detect comes from that replay.
- **Requests caught:** for attacks that send HTTP requests, how many of the requests the attack's source sent during the attack raised a detection for the attack's technique. An attack can count as detected while most of its requests go unrecognised.
- **Recall** is the share of attack episodes with at least one true-positive alert; **precision** is the share of alerts that are true positives.
- **Throughput** is replay speed on the evaluation machine, not live capture speed.
