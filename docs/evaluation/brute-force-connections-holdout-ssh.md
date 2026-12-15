# Detection evaluation: holdout-ssh

Generated 2026-12-15 10:02 UTC. Engine: v2, behaviour detectors and the content rules they don't replace, 6 enabled content rules.

## Summary

| Measure | Result |
|---|---|
| Attack episodes detected (recall) | 2 of 4 (50%) |
| Alerts raised | 2 |
| Alerts that point at a real attack (precision) | 2 of 2 (100%) |
| False-positive alerts | 0 |
| Median time to detect | 18.8 s |
| Web attack requests caught | — |
| Packets replayed | 5,864 (5,864 IP or ARP) |
| Per-packet detections | 2 |
| Replay throughput | 1,250 packets/s |

## Attack episodes

| # | Attack | ATT&CK | Evasion | Detected | Time to detect | Requests caught | Detected by |
|---|---|---|---|---|---|---|---|
| 1 | `ssh_bruteforce_1_thread` | T1110.001 | — | **no** | — | — | — |
| 2 | `ssh_password_spray` | T1110.003 | — | yes | 6.1 s | — | Brute force |
| 3 | `ssh_guessing_openssh_client` | T1110.001 | — | yes | 31.5 s | — | Brute force |
| 4 | `ssh_bruteforce_slow` | T1110.001 | low and slow: fewer than 10 attempts a minute | **no** | — | — | — |

## Alerts by rule

| Rule | Scored as | Alerts | True positive | False positive |
|---|---|---|---|---|
| Brute force | T1110.001 | 2 | 2 | 0 |

## False positives by reason

None.

## Response simulation

What automatic blocking would have done if switched on, with minimum severity high and established connections only (see `docs/RESPONSE.md`). Only gateway hosts are protected, as the lab sensor sits on the bridge.

**Hosts other than the attacker that would be blocked: 0**

| Address | Role | Blocked at (UTC) | Because of |
|---|---|---|---|
| 172.28.0.10 | attacker | 09:49:50 | Brute force |

| Decision per detection | Count |
|---|---|
| block | 1 |
| skipped: already blocked | 1 |

## Method

- **Replay:** every packet in the recording goes through the rules, in capture order, timed by its capture time.
- **Alerts:** detections are folded into alerts as the live engine does: same rule, source and destination, within 60 s of the alert's previous packet.
- **True positive:** an alert with a detection from the attack's source, between 1 s before the attack started and 5 s after it ended, from a rule or detector that declares one of the attack's ATT&CK techniques (sub-techniques match their parent). Rules that declare none never count as detecting an attack.
- **False positive:** every other alert, including alerts on attack traffic from a rule meant for a different technique.
- **Requests caught:** for attacks that send HTTP requests, how many of the requests the attack's source sent during the attack raised a detection for the attack's technique. An attack can count as detected while most of its requests go unrecognised.
- **Recall** is the share of attack episodes with at least one true-positive alert; **precision** is the share of alerts that are true positives.
- **Throughput** is replay speed on the evaluation machine, not live capture speed.
