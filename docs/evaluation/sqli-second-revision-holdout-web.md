# Detection evaluation: holdout-web

Generated 2026-12-14 08:14 UTC. Engine: v2, behaviour detectors and the content rules they don't replace, 6 enabled content rules.

## Summary

| Measure | Result |
|---|---|
| Attack episodes detected (recall) | 5 of 5 (100%) |
| Alerts raised | 4 |
| Alerts that point at a real attack (precision) | 4 of 4 (100%) |
| False-positive alerts | 0 |
| Median time to detect | 0.0 s |
| Web attack requests caught | 180 of 186 (97%) |
| Packets replayed | 3,186 (3,185 IP or ARP) |
| Per-packet detections | 183 |
| Replay throughput | 1,684 packets/s |

## Attack episodes

| # | Attack | ATT&CK | Evasion | Detected | Time to detect | Requests caught | Detected by |
|---|---|---|---|---|---|---|---|
| 1 | `sql_injection_tampered` | T1190 | tamper scripts: /**/ for spaces, BETWEEN for comparisons | yes | 0.5 s | 165 of 171 (96%) | Directory Traversal Attempt, SQL Injection Attempt, XSS Attempt Detection |
| 2 | `sql_injection_manual` | T1190 | — | yes | 0.0 s | 4 of 4 (100%) | SQL Injection Attempt |
| 3 | `xss_variants` | T1190 | mixed case and double URL encoding | yes | 0.0 s | 4 of 4 (100%) | XSS Attempt Detection |
| 4 | `directory_traversal_variants` | T1190 | double URL encoding and Windows separators | yes | 0.0 s | 3 of 3 (100%) | Directory Traversal Attempt |
| 5 | `command_injection_variants` | T1190, T1059.004 | $IFS instead of spaces, newline separator | yes | 0.0 s | 4 of 4 (100%) | Directory Traversal Attempt, Shell Command Injection |

## Alerts by rule

| Rule | Scored as | Alerts | True positive | False positive |
|---|---|---|---|---|
| SQL Injection Attempt | T1190 | 1 | 1 | 0 |
| XSS Attempt Detection | T1190 | 1 | 1 | 0 |
| Directory Traversal Attempt | T1190 | 1 | 1 | 0 |
| Shell Command Injection | T1190, T1059.004 | 1 | 1 | 0 |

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
