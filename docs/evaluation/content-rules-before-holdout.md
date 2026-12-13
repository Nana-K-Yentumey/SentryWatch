# Detection evaluation: holdout

Generated 2026-12-13 11:26 UTC. Engine: v2, behaviour detectors and the content rules they don't replace, 12 enabled content rules.

## Summary

| Measure | Result |
|---|---|
| Attack episodes detected (recall) | 4 of 6 (67%) |
| Alerts raised | 19 |
| Alerts that point at a real attack (precision) | 3 of 19 (16%) |
| False-positive alerts | 16 |
| Median time to detect | 0.2 s |
| Packets replayed | 8,142 (8,142 IP or ARP) |
| Per-packet detections | 346 |
| Replay throughput | 2,911 packets/s |

## Attack episodes

| # | Attack | ATT&CK | Evasion | Detected | Time to detect | Detected by |
|---|---|---|---|---|---|---|
| 1 | `port_scan_connect` | T1046 | — | yes | 0.1 s | Port scan |
| 2 | `port_scan_range` | T1046 | — | yes | 0.2 s | Port scan |
| 3 | `port_scan_slow_20` | T1046 | low and slow: stays under per-second rate thresholds | **no** | — | — |
| 4 | `host_sweep_tcp` | T1018 | — | yes | 0.1 s | Host sweep |
| 5 | `ssh_bruteforce_2_threads` | T1110.001 | — | **no** | — | — |
| 6 | `ftp_bruteforce_8_threads` | T1110.001 | — | yes | 10.8 s | Brute force |

## Alerts by rule

| Rule | Scored as | Alerts | True positive | False positive |
|---|---|---|---|---|
| FTP Login Attempt | none | 8 | 0 | 8 |
| DNS Zone Transfer | none | 2 | 0 | 2 |
| Telnet Access Attempt | none | 2 | 0 | 2 |
| SMB Connection Attempt | none | 2 | 0 | 2 |
| SQL Injection Attempt | T1190 | 1 | 0 | 1 |
| Port scan | T1046 | 1 | 1 | 0 |
| RDP Connection Attempt | none | 1 | 0 | 1 |
| Host sweep | T1018 | 1 | 1 | 0 |
| Brute force | T1110.001 | 1 | 1 | 0 |

## False positives by reason

| Reason | Alerts |
|---|---|
| attacker traffic, rule doesn't match the attack | 10 |
| source is the benign host | 6 |

## Method

- **Replay:** every packet in the recording goes through the rules, in capture order, timed by its capture time.
- **Alerts:** detections are folded into alerts as the live engine does: same rule, source and destination, within 60 s of the alert's previous packet.
- **True positive:** an alert with a detection from the attack's source, between 1 s before the attack started and 5 s after it ended, from a rule or detector that declares one of the attack's ATT&CK techniques (sub-techniques match their parent). Rules that declare none never count as detecting an attack.
- **False positive:** every other alert, including alerts on attack traffic from a rule meant for a different technique.
- **Recall** is the share of attack episodes with at least one true-positive alert; **precision** is the share of alerts that are true positives.
- **Throughput** is replay speed on the evaluation machine, not live capture speed.
