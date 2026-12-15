# Evaluation Results

Every result here comes from replaying a labelled lab recording through the detection engine with `python -m app.cli evaluate` (method: [lab/README.md](../../lab/README.md) and each report's *Method* section).

- **Development recording** (`lab/captures/baseline`): 12 attacks. Detectors are developed against this one.
- **Held-out recording** (`lab/captures/holdout`): 6 variants of those attacks with different tools, speeds and thread counts. Used to check that detection wasn't fitted to the development recording.
- **Four more recordings,** each made to check one later change: held-out web, held-out SQL injection, spoofing and held-out SSH. They're described in [lab/README.md](../../lab/README.md).

The current totals across all six recordings are under [In the dashboard](#in-the-dashboard), and the history of each change below.

## Behaviour detectors (Phases 2–3)

| Engine | Recording | Attacks detected | Alerts that point at a real attack | False-positive alerts | Report |
|---|---|---|---|---|---|
| v1: per-packet rules | Development | 8 of 12 | 11 of 94 (12%) | 83 | [baseline.md](baseline.md) |
| v1: per-packet rules | Held-out | 5 of 6 | 3 of 71 (4%) | 68 | [baseline-holdout.md](baseline-holdout.md) |
| v2, first version | Development | 5 of 12 | 6 of 25 (24%) | 19 | `behaviour.md` at commit `be10383` |
| v2, first version | Held-out (unseen) | 2 of 6 | 3 of 18 (17%) | 15 | `behaviour-holdout.md` at commit `be10383` |
| v2 + change 1 | Development | 5 of 12 | 6 of 25 (24%) | 19 | `behaviour.md` at commit `4b3ef4c` |
| v2 + change 1 | Held-out (seen) | 3 of 6 | 3 of 18 (17%) | 15 | `behaviour-holdout.md` at commit `4b3ef4c` |
| v2 + changes 1–2 | Development | 7 of 12 | 7 of 26 (27%) | 19 | [behaviour.md](behaviour.md) |
| v2 + changes 1–2 | Held-out (seen) | 4 of 6 | 4 of 19 (21%) | 15 | [behaviour-holdout.md](behaviour-holdout.md) |

*v1* results were recorded while the per-packet scan, ping and SSH rules were switched on. They are now switched off, so `--engine v1` today runs the remaining content rules only; the v1 reports above are reproducible from the commit that added them.

*v2* runs the behaviour detectors ([DETECTIONS.md](../DETECTIONS.md)) and the content rules they don't replace. [Change 1](../DETECTION-HISTORY.md#changes) keeps reporting an attack while it continues; change 2 counts ARP requests as host-sweep probes. Only the first v2 row was scored on unseen held-out data. These rows are the state after Phase 3; later changes, below, improved them.

## Content rules (Phase 4)

v2 engine before and after the content-rule changes planned in [DETECTION-HISTORY.md](../DETECTION-HISTORY.md#content-rules). Both sides use the same code and declare ATT&CK techniques the same way; "before" uses the rule file as it was just before the patterns were rewritten.

| Recording | Before: attacks detected | Before: alerts that point at a real attack | After: attacks detected | After: alerts that point at a real attack |
|---|---|---|---|---|
| Development | 7 of 12 | 6 of 26 (23%) | **9 of 12** | **9 of 9 (100%)** |
| Held-out | 4 of 6 | 3 of 19 (16%) | 4 of 6 | **3 of 3 (100%)** |
| Held-out web (scored once, after the changes) | 3 of 5 | 2 of 6 (33%) | **5 of 5** | **4 of 4 (100%)** |

Reports: `content-rules-before*.md` and `content-rules-after*.md` in this folder.

- **No false positives remain** on any recording. The harmless searches built to look like attacks ("select from the menu", "fish & chips", "1=1 lunch deal") no longer trip any rule.
- **Every hand-written held-out web attack request is caught by the right rule: 15 of 15.** That includes mixed-case tags, double encoding, `....//` traversal, `$IFS` and a newline used as a command separator.
- **Per request, SQL injection detection is much weaker than these numbers suggest.** Of about 163 injection requests from the tampered `sqlmap` run, 43 (26%) were matched. The episode counts as detected because `sqlmap` sends many requests and some match. The missed ones use structures the patterns don't cover: a closing bracket before `AND`, `BETWEEN … AND …`, `ORDER BY`, `CASE WHEN` and `RLIKE`. A careful attacker who sends one well-chosen payload could get through. The patterns were **not** tuned against these held-out requests; improving them needs a fresh held-out recording to check against.
- **Still missed by design:** slow scans, SSH guessing that tries several passwords per connection (#18), and web-login brute force.

## SQL injection, second revision

Reports now include **requests caught**: for attacks that send HTTP requests, how many of the attacker's requests raised a detection for the attack's technique. This makes visible what "attack detected" hid in Phase 4.

First revision → second revision (plus a decoder fix and one XSS fix, see [DETECTION-HISTORY.md](../DETECTION-HISTORY.md#sql-injection-second-revision-planned-2026-12-14)). Every recording keeps zero false positives.

| Recording | Attack | Requests caught, first revision | Requests caught, second revision |
|---|---|---|---|
| Development | `sql_injection` (sqlmap) | 14 of 45 (31%) | **40 of 45 (89%)** |
| Development | `xss` | 3 of 4 | **4 of 4** |
| Held-out web (seen) | `sql_injection_tampered` (sqlmap, tamper scripts) | 43 of 171 (25%) | **165 of 171 (96%)** |
| **Held-out SQL injection (unseen, scored once)** | `sqlmap_error_and_time` | 994 of 2366 (42%) | **2335 of 2366 (99%)** |
| | `sqlmap_randomcase_charencode` | 63 of 175 (36%) | **169 of 175 (97%)** |
| | `sqlmap_login_form` (POST body) | 1 of 41 | 1 of 41 |
| | `sql_injection_manual_2` (hand-written) | 1 of 8 | 4 of 8 |

Reports: `sqli-first-revision*.md` and `sqli-second-revision*.md` in this folder.

- **It generalised:** on the unseen held-out recording, `sqlmap` requests caught went from about 40% to 97–99%, with its own SQL-like harmless searches ("order by price", "between 2 and 4 people", "o'reilly's pub") raising nothing.
- **POST bodies are invisible:** `sqlmap` sent every login-form body in a separate packet from its headers, and each packet is checked on its own, so 40 of 41 requests went unseen. This limit was stated in advance; fixing it needs TCP stream reassembly.
- **Four hand-written structures are still missed:** `admin'/*`, `1' || '1'='1`, `HAVING 1=1`, and `ASCII(SUBSTRING(…))>64`. These were the held-out-only structures deliberately left out of the revision, so the held-out check worked as intended.
- **Some requests are uncatchable:** `sqlmap` also sends the parameter's original value and random numbers, which aren't attacks.

## Brute force: attempts inside SSH connections

Counting completed connections → counting login attempts, including failed SSH logins inferred inside a connection ([DETECTION-HISTORY.md](../DETECTION-HISTORY.md#brute-force-password-attempts-inside-ssh-connections-planned-2026-12-15), [issue #18](https://github.com/Nana-K-Yentumey/SentryWatch/issues/18)). Scored once as planned, then again after fixing a double count that scoring found.

| Recording | Attack | Counting connections | As planned | After the fix (current) |
|---|---|---|---|---|
| Development | `ssh_bruteforce` (hydra, 4 threads) | missed | detected, 7.0 s | **detected, 11.2 s** |
| Held-out (seen) | `ssh_bruteforce_2_threads` | missed | not scored | **detected, 17.6 s** |
| **Held-out SSH** (unseen as planned, seen after the fix) | `ssh_bruteforce_1_thread` | missed | detected, 55.9 s ¹ | **detected, 64.3 s** ² |
| | `ssh_password_spray` | detected, 6.1 s | detected, 0.4 s ³ | detected, 7.0 s |
| | `ssh_guessing_openssh_client` | detected, 31.5 s | detected, 24.7 s ³ | detected, 31.5 s |
| | `ssh_bruteforce_slow` (evasion) | missed | detected, 4.9 s ⁴ | missed |
| Held-out SSH | False-positive alerts | 0 | 0 | 0 |

1. Only because of double counting: a connection and the failure reply to its first password both counted.
2. A real detection. Hydra averaged about 8 passwords a minute, but in bursts of 6 on one connection, then a pause of about 30 s. The 60 s window ending at the alert holds 11 passwords, 10 of them counted.
3. Earlier than the attack alone would give, because the previous attack's attempts were still in the window.
4. Not a real detection: the previous attack's attempts were still in the 60 s window, and the alert's evidence holds only those.

The first two columns were scored before [each attack was credited only with its own detections](#crediting-each-attack-with-its-own-detections-planned-2026-12-15); the current column after. Since then, slow guessing is a miss, as planned for fewer than 10 attempts a minute.

Reports: `brute-force-connections*.md` (counting connections), `brute-force-attempts-planned-holdout-ssh.md` (as planned) and `brute-force-attempts*.md` (current) in this folder.

- **SSH password guessing is now detected** on every recording where it runs at 10 or more attempts a minute: hydra with 1, 2 and 4 threads, a password spray, and the OpenSSH client.
- **The office client's SSH use raised nothing:** mistyped passwords before a successful login, a deploy script's three quick connections, longer sessions, and the regular logins and port checks of every recording.
- **The two false positives** on these recordings are the decoy scans in the spoofing recording, as before.

## Crediting each attack with its own detections (planned 2026-12-15)

**Why:** an attack counts as detected when an alert from its source, for its technique, has a detection inside its time window. That can't tell where the detection's evidence came from. Lab attacks follow each other 15 s apart, and the behaviour detectors look back up to 60 s, so a detection made of one attack's traffic can be credited to the next. On the held-out SSH recording, the slow password-guessing run counted as detected on the previous attack's attempts, though replaying it alone raises nothing.

**Planned change**, written before the code and before rescoring:

1. **Each attack is also replayed alone:** during the normal replay, every packet inside an attack's time window (the same window and grace periods as now) also goes to a fresh engine kept for that attack only. It starts with no history, so its detections can only come from traffic inside the window. That window still holds the office client's normal traffic.
2. **Detected means detected both ways:** in the full replay, as now, and alone. Time to detect is taken from the replay alone, because the full replay's first detection may be the previous attack's.
3. **Alerts are judged as before:** an alert that points at a real attack stays a true positive even when it is credited to the wrong attack, so precision and false positives don't change.
4. **Where it applies:** every SentryWatch score, for the original rules and the current engine, in `evaluate`, `check-detections`, `evaluation-summary` and `compare`. Suricata's alerts come from one run over the whole recording, so its attacks can't be replayed alone without running Suricata once per attack. Its scores stay as they are, which can only favour Suricata.

**Expected effect:** the slow SSH run stops counting as detected. Other attacks that start within 60 s of an earlier one from the same attacker may change too; every change is reported, whichever way it goes.

**Limit:** an attack replayed alone loses state from before its window, such as connections opened earlier. The grace period before each attack is 1 s, and every lab attack opens its own connections, so this shouldn't hide any detection, but it isn't proven.

### Results (2026-12-15)

Built as planned and rescored on all six recordings, for the original rules and the current engine:

- **One attack changed:** `ssh_bruteforce_slow` is no longer counted as detected, as expected. No other attack changed, for either engine, on any recording.
- **Times to detect** changed where an earlier attack's traffic had made a detection come sooner: on the held-out SSH recording, 7.0 s for the password spray (was 0.4 s) and 31.5 s for the OpenSSH client (was 24.7 s).
- **Totals:** the current engine detects 30 of 34 attacks, the original rules 26 of 34. Alerts and false positives are unchanged.
- **Cost:** the extra per-attack replays are timed separately and left out of reported throughput. `check-detections` over all six recordings takes about 55 s.

## What the numbers mean

- **The behaviour detectors raised no false positives** on either recording. Every remaining v2 false positive comes from content rules that are still running unchanged: rules that only check a port number (Telnet, RDP, SMB, DNS, FTP) firing on scan probes and normal FTP use, and a SQL rule matching a menu search.
- **v1's higher recall is mostly noise that happens to overlap attacks.** Its ping rule alerts on *every* ping and its SSH rule on *every* packet to port 22, so it "detects" sweeps and brute force while raising 60 to 68 false alarms per recording. Precision shows that: 12% and 4%.
- **Local host sweeps need ARP.** A machine has to resolve each local address over ARP before it can send to it, so `nmap`'s ping sweep of 254 addresses put only 4 pings on the wire. Counting ARP requests ([change 2](../DETECTION-HISTORY.md#changes)) now catches all three lab sweeps, including the ARP-only one built to evade an IP-based IDS, with no added false positives.
- **v2's remaining misses, and why:**
  - **SSH password guessing:** Hydra tried several passwords per connection, so it opened 9 connections in 51 s on the development recording, one under the threshold. This blind spot was documented before testing, and the threshold was not lowered to fit the result.
  - **Slow scans** (one port every 3–6 s): below the rate threshold, as documented.
  - **Web attacks** (XSS, command injection, web-form brute force): URL-encoded payloads defeat the content rules, and no detector counts web logins. These are content-rule problems, not behaviour ones.

## Regression check

[`regression-baseline.json`](regression-baseline.json) records, for each committed recording, which attacks the engine detects and how many false-positive alerts it raises. To compare a change with it:

```bash
cd backend
python -m app.cli check-detections            # every recording in lab/captures
python -m app.cli check-detections --write    # record an improvement as the new baseline
```

The check exits with code 3 in two cases: an attack the baseline detects is no longer detected, or a recording raises more false positives. It names the attack or recording. A newly detected attack doesn't make up for a lost one, because the check compares attacks by name, not by count. Improvements never fail the check, but it asks for them to be recorded with `--write`, so the baseline only ever moves forward on purpose. CI runs it on every change.

## In the dashboard

The **Evaluation** page shows these results inside the product. It compares two things on every committed recording:

- **The original rules:** the rule files SentryWatch started from, run as they were. They live in [original-rules/](original-rules/README.md), and reproduce the original development result exactly.
- **The current engine.**

Its data is `backend/app/evaluation/results.json`:

```bash
cd backend
python -m app.cli evaluation-summary            # regenerate after changing rules or recordings
python -m app.cli evaluation-summary --check    # fail if the committed file is out of date (CI runs this)
```

Across all 34 attacks in the six recordings:

| | Original rules | Current engine |
|---|---|---|
| Attacks detected | 26 | 30 |
| Alerts that point at a real attack | 22 of 341 (6%) | 29 of 31 (94%) |
| False alarms | 319 | 2 |

The original rules count a few more scans and password-guessing runs as detected, because they alert on every ping and every packet to an SSH or FTP port, and so overlap some attacks by chance. The page says so next to the numbers.

