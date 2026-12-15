# Evaluation

How SentryWatch's detection is measured, what the numbers are, and what they don't show.

## Method

1. **Record.** The [attack lab](../lab/README.md) runs real attack tools (`nmap`, `hydra`, `sqlmap`, `curl`) from an attacker container against a victim, while an office client generates normal traffic. Everything on the lab network is captured, and each attack's start and end are recorded on the same clock as the packets.
2. **Replay.** `python -m app.cli evaluate RECORDING` feeds every packet, in capture order, through the same detection core the live engine runs, timed by capture time.
3. **Score.** Detections are folded into alerts as the live engine does (same rule, source and destination, within 60 seconds), then scored against the attacks.

The method was written down before each round of changes: plans and thresholds in [DETECTION-HISTORY.md](DETECTION-HISTORY.md), the response rules in [RESPONSE.md](RESPONSE.md), and the comparison method in [COMPARISON.md](COMPARISON.md). Each round also had held-out recordings, made before any design and scored once.

## Metrics

| Metric | Definition |
|---|---|
| **Attack detected** | At least one true-positive alert for it, from a rule that also fires when the attack's time window is replayed alone through a fresh engine. A detection resting on an earlier attack's traffic doesn't count |
| **True-positive alert** | From the attacker's address, between 1 s before the attack started and 5 s after it ended, from a rule that names one of the attack's ATT&CK techniques (sub-techniques match their parent) |
| **False-positive alert** | Every other alert, including alerts on attack traffic from a rule meant for a different technique |
| **Alerts that point at a real attack** | True-positive alerts as a share of all alerts (precision) |
| **Time to detect** | From the attack's start to its first true-positive detection in the replay alone |
| **Requests caught** | For web attacks: the share of the attacker's HTTP requests during the attack that raised a detection for its technique. A tool that sends hundreds of requests can count as "detected" while most of them go unrecognised; this exposes that. |

A rule that names no technique never counts as detecting an attack. The [Suricata comparison](COMPARISON.md) adds an "any alert" score for tools whose rules mostly name none.

## Dataset

Six committed recordings in `lab/captures/`, 34 attacks in all:

| Recording | Attacks | Packets | What it's for |
|---|---|---|---|
| Development (`baseline`) | 12 | 9,017 | Scans, sweeps, password guessing and web attacks; detectors are developed against it |
| Held-out (`holdout`) | 6 | 8,142 | Variants with different tools, speeds and thread counts, recorded before the behaviour detectors were built |
| Held-out web | 5 | 3,185 | Web attacks with new payloads, encodings and evasions, recorded before the content rules changed |
| Held-out SQL injection | 4 | 32,135 | Unseen `sqlmap` techniques and hand-written injections, recorded before the second revision |
| Held-out SSH | 4 | 5,864 | SSH password guessing with one thread, a password spray, the OpenSSH client and a slowed-down run, recorded before the brute-force detector counted attempts inside connections |
| Spoofing | 3 | 2,664 | A decoy scan forged from innocent hosts, then real attacks: checks automatic blocking |

The office client's normal traffic is deliberately suspicious-looking in places: menu searches such as "select from the menu" and "drop my table reservation", regular SSH and FTP logins, pings and port checks. A false-alarm rate measured on obviously harmless traffic would mean nothing. Full description: [lab/README.md](../lab/README.md#normal-traffic).

## Results

Across all 34 attacks (the dashboard's **Evaluation** page shows the same, from `backend/app/evaluation/results.json`):

| | Original rules | Current engine |
|---|---|---|
| Attacks detected | 26 | 31\* |
| Alerts that point at a real attack | 22 of 341 (6%) | 29 of 31 (94%) |
| False-positive alerts | 319 | 2 |

\* Including the slow SSH password guessing run, which is credited only because the previous attack's attempts were still in the detector's 60 s window. Replayed on its own, it isn't detected.

- **The original rules** are the rule files SentryWatch started from ([original-rules/](evaluation/original-rules/README.md)). Replayed, they reproduce the first measurement exactly.
- **Why the original rules "detect" so much:** they alert on every ping and every packet to an SSH or FTP port. They fire throughout the recordings and overlap some attacks by chance. That's why they count a few scans and password-guessing runs the current engine misses.
- **The current engine's two false positives** are the decoy scans in the spoofing recording: forged scans the scan detector correctly reports as scans. Automatic blocking refuses to act on them.
- **Held-out recordings:** the current engine detects 5 of 6, 5 of 5, 4 of 4 and 4 of 4 (3 of them real, see above), with no false positives. All four have since informed changes: one revealed a bug that was then fixed, the web rules were revised after two others were scored, and the SSH recording revealed a double count that was then fixed. So these aren't unseen results. Each recording's first score is kept in [evaluation/](evaluation/README.md).
- **SSH password guessing:** detected at 10 or more attempts a minute, even when one connection carries several passwords, by inferring failed logins from encrypted packet sizes ([details](evaluation/README.md#brute-force-attempts-inside-ssh-connections)).
- **Web requests caught:** after the second SQL injection revision, 97–99% of `sqlmap`'s requests on the unseen recording, up from about 40%.

Per-recording reports, before and after each change: [evaluation/](evaluation/README.md). Against Suricata on the same recordings: [COMPARISON.md](COMPARISON.md).

## Known misses

| Attack | Why it's missed |
|---|---|
| Slow port scans (one probe every few seconds) | Below the scan detector's rate threshold: a documented miss, set before testing ([DETECTIONS.md](DETECTIONS.md)) |
| Slow password guessing (below 10 attempts a minute) | Below the brute-force threshold: a documented miss, set before testing. The totals count the lab's slow SSH run as detected only because of the previous attack, as noted above |
| Web-form password guessing | No detector counts failed web logins |
| SQL injection in POST bodies sent in their own packet | Each packet is checked on its own; this needs TCP stream reassembly |

## Limitations

- **Small and synthetic:** six recordings and 34 attacks, on a Docker network, with scripted normal traffic. Real networks have far more traffic and variety, so the false-positive rate here is a lower bound, not a forecast.
- **One author:** the same person wrote the attacks, the detection rules and the scoring. The held-out recordings limit how far detection could be fitted to the data, but don't remove the bias.
- **Seen data:** the web rules were revised after the held-out web and SQL injection recordings had been scored, and the brute-force detector after the held-out SSH recording, so later results on those recordings are on data the detection has seen. [DETECTION-HISTORY.md](DETECTION-HISTORY.md) labels each result.
- **Encrypted traffic:** content rules can't read encrypted payloads. Behaviour detectors still work, because they count connections and look at packet sizes rather than reading payloads.
- **Replay, not a live network:** results come from replaying recordings. Live capture uses the same code and was checked against the lab, but not measured at scale. Throughput is about 1,700 packets a second, limited mostly by packet parsing.

## Keeping the numbers true

- **Regression check:** CI replays every recording on every change and fails if an attack the [regression baseline](evaluation/regression-baseline.json) detects is missed, or false alarms rise.
- **Evaluation page:** CI regenerates the page's results and fails if the committed file differs.
