# Detection evaluation: holdout-ssh

Generated 2026-12-15 11:23 UTC. Engine: v2, behaviour detectors and the content rules they don't replace, 6 enabled content rules.

## Summary

| Measure | Result |
|---|---|
| Attack episodes detected (recall) | 3 of 4 (75%) |
| Alerts raised | 5 |
| Alerts that point at a real attack (precision) | 5 of 5 (100%) |
| False-positive alerts | 0 |
| Median time to detect | 31.5 s |
| Web attack requests caught | — |
| Packets replayed | 5,864 (5,864 IP or ARP) |
| Per-packet detections | 5 |
| Replay throughput | 1,887 packets/s |

## Attack episodes

| # | Attack | ATT&CK | Evasion | Detected | Time to detect | Requests caught | Detected by |
|---|---|---|---|---|---|---|---|
| 1 | `ssh_bruteforce_1_thread` | T1110.001 | — | yes | 64.3 s | — | Brute force |
| 2 | `ssh_password_spray` | T1110.003 | — | yes | 7.0 s | — | Brute force |
| 3 | `ssh_guessing_openssh_client` | T1110.001 | — | yes | 31.5 s | — | Brute force |
| 4 | `ssh_bruteforce_slow` | T1110.001 | low and slow: fewer than 10 attempts a minute | **no** | — | — | — |

## Alerts by rule

| Rule | Scored as | Alerts | True positive | False positive |
|---|---|---|---|---|
| Brute force | T1110.001 | 5 | 5 | 0 |

## False positives by reason

None.

## Response simulation

What automatic blocking would have done if switched on, with minimum severity high and established connections only (see `docs/RESPONSE.md`). Only gateway hosts are protected, as the lab sensor sits on the bridge.

**Hosts other than the attacker that would be blocked: 0**

| Address | Role | Blocked at (UTC) | Because of |
|---|---|---|---|
| 172.28.0.10 | attacker | 09:46:32 | Brute force |

| Decision per detection | Count |
|---|---|
| skipped: already blocked | 4 |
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
