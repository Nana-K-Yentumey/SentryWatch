# Detection evaluation: holdout-sqli

Generated 2026-12-14 08:14 UTC. Engine: v2, behaviour detectors and the content rules they don't replace, 6 enabled content rules.

## Summary

| Measure | Result |
|---|---|
| Attack episodes detected (recall) | 4 of 4 (100%) |
| Alerts raised | 3 |
| Alerts that point at a real attack (precision) | 3 of 3 (100%) |
| False-positive alerts | 0 |
| Median time to detect | 0.2 s |
| Web attack requests caught | 2509 of 2590 (97%) |
| Packets replayed | 32,135 (32,135 IP or ARP) |
| Per-packet detections | 2,515 |
| Replay throughput | 1,807 packets/s |

## Attack episodes

| # | Attack | ATT&CK | Evasion | Detected | Time to detect | Requests caught | Detected by |
|---|---|---|---|---|---|---|---|
| 1 | `sqlmap_error_and_time` | T1190 | — | yes | 1.3 s | 2335 of 2366 (99%) | Directory Traversal Attempt, SQL Injection Attempt, XSS Attempt Detection |
| 2 | `sqlmap_randomcase_charencode` | T1190 | random case, full character encoding | yes | 0.2 s | 169 of 175 (97%) | Directory Traversal Attempt, SQL Injection Attempt, XSS Attempt Detection |
| 3 | `sqlmap_login_form` | T1190 | payload in the request body, which may arrive in a later packet | yes | 0.2 s | 1 of 41 (2%) | Directory Traversal Attempt, SQL Injection Attempt, XSS Attempt Detection |
| 4 | `sql_injection_manual_2` | T1190 | — | yes | 0.0 s | 4 of 8 (50%) | SQL Injection Attempt |

## Alerts by rule

| Rule | Scored as | Alerts | True positive | False positive |
|---|---|---|---|---|
| SQL Injection Attempt | T1190 | 1 | 1 | 0 |
| XSS Attempt Detection | T1190 | 1 | 1 | 0 |
| Directory Traversal Attempt | T1190 | 1 | 1 | 0 |

## False positives by reason

None.

## Method

- **Replay:** every packet in the recording goes through the rules, in capture order, timed by its capture time.
- **Alerts:** detections are folded into alerts as the live engine does: same rule, source and destination, within 60 s of the alert's previous packet.
- **True positive:** an alert with a detection from the attack's source, between 1 s before the attack started and 5 s after it ended, from a rule or detector that declares one of the attack's ATT&CK techniques (sub-techniques match their parent). Rules that declare none never count as detecting an attack.
- **False positive:** every other alert, including alerts on attack traffic from a rule meant for a different technique.
- **Requests caught:** for attacks that send HTTP requests, how many of the requests the attack's source sent during the attack raised a detection for the attack's technique. An attack can count as detected while most of its requests go unrecognised.
- **Recall** is the share of attack episodes with at least one true-positive alert; **precision** is the share of alerts that are true positives.
- **Throughput** is replay speed on the evaluation machine, not live capture speed.
