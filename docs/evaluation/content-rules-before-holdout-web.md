# Detection evaluation: holdout-web

Generated 2026-12-13 11:26 UTC. Engine: v2, behaviour detectors and the content rules they don't replace, 12 enabled content rules.

## Summary

| Measure | Result |
|---|---|
| Attack episodes detected (recall) | 3 of 5 (60%) |
| Alerts raised | 6 |
| Alerts that point at a real attack (precision) | 2 of 6 (33%) |
| False-positive alerts | 4 |
| Median time to detect | 0.0 s |
| Packets replayed | 3,186 (3,185 IP or ARP) |
| Per-packet detections | 35 |
| Replay throughput | 4,909 packets/s |

## Attack episodes

| # | Attack | ATT&CK | Evasion | Detected | Time to detect | Detected by |
|---|---|---|---|---|---|---|
| 1 | `sql_injection_tampered` | T1190 | tamper scripts: /**/ for spaces, BETWEEN for comparisons | yes | 0.5 s | Directory Traversal Attempt |
| 2 | `sql_injection_manual` | T1190 | — | yes | 0.0 s | SQL Injection Attempt |
| 3 | `xss_variants` | T1190 | mixed case and double URL encoding | **no** | — | — |
| 4 | `directory_traversal_variants` | T1190 | double URL encoding and Windows separators | yes | 0.0 s | Directory Traversal Attempt |
| 5 | `command_injection_variants` | T1190, T1059.004 | $IFS instead of spaces, newline separator | **no** | — | — |

## Alerts by rule

| Rule | Scored as | Alerts | True positive | False positive |
|---|---|---|---|---|
| SQL Injection Attempt | T1190 | 3 | 1 | 2 |
| FTP Login Attempt | none | 2 | 0 | 2 |
| Directory Traversal Attempt | T1190 | 1 | 1 | 0 |

## False positives by reason

| Reason | Alerts |
|---|---|
| source is the benign host | 4 |

## Method

- **Replay:** every packet in the recording goes through the rules, in capture order, timed by its capture time.
- **Alerts:** detections are folded into alerts as the live engine does: same rule, source and destination, within 60 s of the alert's previous packet.
- **True positive:** an alert with a detection from the attack's source, between 1 s before the attack started and 5 s after it ended, from a rule or detector that declares one of the attack's ATT&CK techniques (sub-techniques match their parent). Rules that declare none never count as detecting an attack.
- **False positive:** every other alert, including alerts on attack traffic from a rule meant for a different technique.
- **Recall** is the share of attack episodes with at least one true-positive alert; **precision** is the share of alerts that are true positives.
- **Throughput** is replay speed on the evaluation machine, not live capture speed.
