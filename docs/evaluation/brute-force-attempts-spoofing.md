# Detection evaluation: spoofing

Generated 2026-12-15 11:23 UTC. Engine: v2, behaviour detectors and the content rules they don't replace, 6 enabled content rules.

## Summary

| Measure | Result |
|---|---|
| Attack episodes detected (recall) | 3 of 3 (100%) |
| Alerts raised | 5 |
| Alerts that point at a real attack (precision) | 3 of 5 (60%) |
| False-positive alerts | 2 |
| Median time to detect | 0.2 s |
| Web attack requests caught | 2 of 2 (100%) |
| Packets replayed | 2,664 (2,664 IP or ARP) |
| Per-packet detections | 6 |
| Replay throughput | 1,489 packets/s |

## Attack episodes

| # | Attack | ATT&CK | Evasion | Detected | Time to detect | Requests caught | Detected by |
|---|---|---|---|---|---|---|---|
| 1 | `decoy_scan` | T1046 | decoy source addresses: the office client's and the spare host's | yes | 0.2 s | — | Port scan |
| 2 | `sql_injection_after_decoys` | T1190 | — | yes | 0.0 s | 2 of 2 (100%) | SQL Injection Attempt |
| 3 | `ftp_bruteforce_after_decoys` | T1110.001 | — | yes | 20.5 s | — | Brute force |

## Alerts by rule

| Rule | Scored as | Alerts | True positive | False positive |
|---|---|---|---|---|
| Port scan | T1046 | 3 | 1 | 2 |
| SQL Injection Attempt | T1190 | 1 | 1 | 0 |
| Brute force | T1110.001 | 1 | 1 | 0 |

## False positives by reason

| Reason | Alerts |
|---|---|
| source is the benign host | 1 |
| source is the spare host | 1 |

## Response simulation

What automatic blocking would have done if switched on, with minimum severity high and established connections only (see `docs/RESPONSE.md`). Only gateway hosts are protected, as the lab sensor sits on the bridge.

**Hosts other than the attacker that would be blocked: 0**

| Address | Role | Blocked at (UTC) | Because of |
|---|---|---|---|
| 172.28.0.10 | attacker | 09:19:01 | SQL Injection Attempt |

| Decision per detection | Count |
|---|---|
| skipped: below the minimum severity | 3 |
| skipped: already blocked | 2 |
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
