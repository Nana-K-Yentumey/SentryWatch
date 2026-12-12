# Detection evaluation: baseline

Generated 2026-12-12 21:09 UTC. Engine: content rules (per-packet signature matching), 15 enabled rules.

## Summary

| Measure | Result |
|---|---|
| Attack episodes detected (recall) | 8 of 12 (67%) |
| Alerts raised | 94 |
| Alerts that point at a real attack (precision) | 11 of 94 (12%) |
| False-positive alerts | 83 |
| Median time to detect | 0.3 s |
| Packets replayed | 9,017 (7,645 IP) |
| Per-packet detections | 2,327 |
| Replay throughput | 2,130 packets/s |

## Attack episodes

| # | Attack | ATT&CK | Evasion | Detected | Time to detect | Detected by |
|---|---|---|---|---|---|---|
| 1 | `port_scan_fast` | T1046 | — | yes | 0.2 s | TCP SYN Scan Detection |
| 2 | `service_scan` | T1046 | — | yes | 0.4 s | Nmap Service Detection, TCP SYN Scan Detection |
| 3 | `port_scan_slow` | T1046 | low and slow: stays under per-second rate thresholds | yes | 12.1 s | TCP SYN Scan Detection |
| 4 | `host_sweep_icmp` | T1018 | — | yes | 0.0 s | ICMP Ping Sweep |
| 5 | `host_sweep_arp` | T1018 | ARP only: no IP packets for an IP-based IDS to inspect | **no** | — | — |
| 6 | `ssh_bruteforce` | T1110.001 | — | yes | 0.3 s | SSH Brute Force Attempt |
| 7 | `ftp_bruteforce` | T1110.001 | — | yes | 0.3 s | FTP Login Attempt |
| 8 | `web_login_bruteforce` | T1110.001 | — | **no** | — | — |
| 9 | `sql_injection` | T1190 | — | yes | 0.8 s | Directory Traversal Attempt |
| 10 | `xss` | T1190 | — | **no** | — | — |
| 11 | `directory_traversal` | T1190 | — | yes | 0.0 s | Directory Traversal Attempt |
| 12 | `command_injection` | T1190, T1059.004 | — | **no** | — | — |

## Alerts by rule

| Rule | Scored as | Alerts | True positive | False positive |
|---|---|---|---|---|
| ICMP Ping Sweep | T1018 | 65 | 5 | 60 |
| FTP Login Attempt | T1110 | 9 | 1 | 8 |
| SSH Brute Force Attempt | T1110 | 4 | 1 | 3 |
| TCP SYN Scan Detection | T1046 | 2 | 1 | 1 |
| Telnet Access Attempt | none | 2 | 0 | 2 |
| RDP Connection Attempt | T1021.001 | 2 | 0 | 2 |
| SMB Connection Attempt | T1021.002 | 2 | 0 | 2 |
| Nmap Service Detection | T1046 | 2 | 2 | 0 |
| Directory Traversal Attempt | T1190 | 2 | 1 | 1 |
| SQL Injection Attempt | T1190 | 1 | 0 | 1 |
| DNS Zone Transfer | T1590.002 | 1 | 0 | 1 |
| Shell Command Injection | T1190 | 1 | 0 | 1 |
| XSS Attempt Detection | T1190 | 1 | 0 | 1 |

## False positives by reason

| Reason | Alerts |
|---|---|
| source is the benign host | 38 |
| attacker traffic, rule doesn't match the attack | 19 |
| source is the victim host | 11 |
| source is the spare host | 11 |
| attacker traffic outside any attack | 3 |
| source is the gateway host | 1 |

## Method

- **Replay:** every packet in the recording goes through the rules, in capture order, timed by its capture time.
- **Alerts:** detections are folded into alerts as the live engine does: same rule, source and destination, within 60 s of the alert's previous packet.
- **True positive:** an alert with a detection from the attack's source, between 1 s before the attack started and 5 s after it ended, from a rule mapped to the attack's ATT&CK technique (sub-techniques match their parent).
- **False positive:** every other alert, including alerts on attack traffic from a rule meant for a different technique.
- **Recall** is the share of attack episodes with at least one true-positive alert; **precision** is the share of alerts that are true positives.
- **Throughput** is replay speed on the evaluation machine, not live capture speed.
