# Detection evaluation: holdout

Generated 2026-12-12 21:37 UTC. Engine: v1, content rules (per-packet signature matching), 15 enabled content rules.

## Summary

| Measure | Result |
|---|---|
| Attack episodes detected (recall) | 5 of 6 (83%) |
| Alerts raised | 71 |
| Alerts that point at a real attack (precision) | 3 of 71 (4%) |
| False-positive alerts | 68 |
| Median time to detect | 0.3 s |
| Packets replayed | 8,142 (5,265 IP) |
| Per-packet detections | 2,165 |
| Replay throughput | 1,884 packets/s |

## Attack episodes

| # | Attack | ATT&CK | Evasion | Detected | Time to detect | Detected by |
|---|---|---|---|---|---|---|
| 1 | `port_scan_connect` | T1046 | — | yes | 0.1 s | TCP SYN Scan Detection |
| 2 | `port_scan_range` | T1046 | — | yes | 0.1 s | TCP SYN Scan Detection |
| 3 | `port_scan_slow_20` | T1046 | low and slow: stays under per-second rate thresholds | yes | 6.1 s | TCP SYN Scan Detection |
| 4 | `host_sweep_tcp` | T1018 | — | **no** | — | — |
| 5 | `ssh_bruteforce_2_threads` | T1110.001 | — | yes | 0.3 s | SSH Brute Force Attempt |
| 6 | `ftp_bruteforce_8_threads` | T1110.001 | — | yes | 0.3 s | FTP Login Attempt |

## Alerts by rule

| Rule | Scored as | Alerts | True positive | False positive |
|---|---|---|---|---|
| ICMP Ping Sweep | T1018 | 42 | 0 | 42 |
| FTP Login Attempt | T1110 | 8 | 1 | 7 |
| SSH Brute Force Attempt | T1110 | 7 | 1 | 6 |
| TCP SYN Scan Detection | T1046 | 6 | 1 | 5 |
| DNS Zone Transfer | T1590.002 | 2 | 0 | 2 |
| Telnet Access Attempt | none | 2 | 0 | 2 |
| SMB Connection Attempt | T1021.002 | 2 | 0 | 2 |
| SQL Injection Attempt | T1190 | 1 | 0 | 1 |
| RDP Connection Attempt | T1021.001 | 1 | 0 | 1 |

## False positives by reason

| Reason | Alerts |
|---|---|
| source is the benign host | 29 |
| attacker traffic, rule doesn't match the attack | 21 |
| source is the victim host | 7 |
| source is the spare host | 7 |
| attacker traffic outside any attack | 4 |

## Method

- **Replay:** every packet in the recording goes through the rules, in capture order, timed by its capture time.
- **Alerts:** detections are folded into alerts as the live engine does: same rule, source and destination, within 60 s of the alert's previous packet.
- **True positive:** an alert with a detection from the attack's source, between 1 s before the attack started and 5 s after it ended, from a rule mapped to the attack's ATT&CK technique (sub-techniques match their parent). Behaviour detectors declare their technique; content rules are scored with the table in `app/evaluation/rule_techniques.py`.
- **False positive:** every other alert, including alerts on attack traffic from a rule meant for a different technique.
- **Recall** is the share of attack episodes with at least one true-positive alert; **precision** is the share of alerts that are true positives.
- **Throughput** is replay speed on the evaluation machine, not live capture speed.
