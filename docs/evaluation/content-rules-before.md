# Detection evaluation: baseline

Generated 2026-12-13 11:26 UTC. Engine: v2, behaviour detectors and the content rules they don't replace, 12 enabled content rules.

## Summary

| Measure | Result |
|---|---|
| Attack episodes detected (recall) | 7 of 12 (58%) |
| Alerts raised | 26 |
| Alerts that point at a real attack (precision) | 6 of 26 (23%) |
| False-positive alerts | 20 |
| Median time to detect | 0.2 s |
| Packets replayed | 9,017 (9,017 IP or ARP) |
| Per-packet detections | 377 |
| Replay throughput | 2,258 packets/s |

## Attack episodes

| # | Attack | ATT&CK | Evasion | Detected | Time to detect | Detected by |
|---|---|---|---|---|---|---|
| 1 | `port_scan_fast` | T1046 | — | yes | 0.2 s | Port scan |
| 2 | `service_scan` | T1046 | — | yes | 26.7 s | Nmap Service Detection |
| 3 | `port_scan_slow` | T1046 | low and slow: stays under per-second rate thresholds | **no** | — | — |
| 4 | `host_sweep_icmp` | T1018 | — | yes | 0.0 s | Host sweep |
| 5 | `host_sweep_arp` | T1018 | ARP only: no IP packets for an IP-based IDS to inspect | yes | 0.1 s | Host sweep |
| 6 | `ssh_bruteforce` | T1110.001 | — | **no** | — | — |
| 7 | `ftp_bruteforce` | T1110.001 | — | yes | 19.9 s | Brute force |
| 8 | `web_login_bruteforce` | T1110.001 | — | **no** | — | — |
| 9 | `sql_injection` | T1190 | — | yes | 0.8 s | Directory Traversal Attempt |
| 10 | `xss` | T1190 | — | **no** | — | — |
| 11 | `directory_traversal` | T1190 | — | yes | 0.0 s | Directory Traversal Attempt |
| 12 | `command_injection` | T1190, T1059.004 | — | **no** | — | — |

## Alerts by rule

| Rule | Scored as | Alerts | True positive | False positive |
|---|---|---|---|---|
| FTP Login Attempt | none | 9 | 0 | 9 |
| Telnet Access Attempt | none | 2 | 0 | 2 |
| RDP Connection Attempt | none | 2 | 0 | 2 |
| SMB Connection Attempt | none | 2 | 0 | 2 |
| Nmap Service Detection | T1046 | 2 | 2 | 0 |
| Directory Traversal Attempt | T1190 | 2 | 1 | 1 |
| SQL Injection Attempt | T1190 | 1 | 0 | 1 |
| DNS Zone Transfer | none | 1 | 0 | 1 |
| Port scan | T1046 | 1 | 1 | 0 |
| Shell Command Injection | T1190, T1059.004 | 1 | 0 | 1 |
| XSS Attempt Detection | T1190 | 1 | 0 | 1 |
| Host sweep | T1018 | 1 | 1 | 0 |
| Brute force | T1110.001 | 1 | 1 | 0 |

## False positives by reason

| Reason | Alerts |
|---|---|
| attacker traffic, rule doesn't match the attack | 13 |
| source is the benign host | 7 |

## Method

- **Replay:** every packet in the recording goes through the rules, in capture order, timed by its capture time.
- **Alerts:** detections are folded into alerts as the live engine does: same rule, source and destination, within 60 s of the alert's previous packet.
- **True positive:** an alert with a detection from the attack's source, between 1 s before the attack started and 5 s after it ended, from a rule or detector that declares one of the attack's ATT&CK techniques (sub-techniques match their parent). Rules that declare none never count as detecting an attack.
- **False positive:** every other alert, including alerts on attack traffic from a rule meant for a different technique.
- **Recall** is the share of attack episodes with at least one true-positive alert; **precision** is the share of alerts that are true positives.
- **Throughput** is replay speed on the evaluation machine, not live capture speed.
