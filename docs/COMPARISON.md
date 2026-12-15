# Comparison with Suricata

SentryWatch and Suricata, run on the same lab recordings and scored by the same rules.

## Method (written 2026-12-14, before scoring)

This was written after one trial run on the development recording, which checked that Suricata ran and that its alerts could be read. That run decided two things below: the checksum rules left out, and the alert direction rule for the any-alert score. No Suricata rule or setting was tuned to the recordings.

### Setup

- **Suricata 8.0.8**, from the `jasonish/suricata:8.0` image, reading each recording offline (`-r`).
- **ET Open rules,** downloaded with `suricata-update` on 2026-12-14. That gave 69,722 rules, 53,740 of them enabled by default. All enabled rules are used as shipped, except:
  - sids 2200073–2200075 (invalid IPv4, TCP and UDP checksum). The lab records on a Docker bridge, where packets carry unfinished checksums because the network stack leaves checksumming to the hardware. On the trial recording these rules raised 5,408 of 5,482 alerts, on every host's traffic. Checksum checking is also switched off (`-k none`).
- **`HOME_NET` = the victim (172.28.0.20).** Suricata's default treats every private address as home. Every lab address is private, so rules written for traffic from outside to inside could never fire.
- **SentryWatch:** engine v2 with its rules as they are on `main`.

### Scoring

Both tools' alerts are scored the same way. Detections are folded into alerts as the live engine does (same rule, source and destination, within 60 s), and the same grace windows apply (1 s before an attack, 5 s after). Each tool gets two scores:

- **Strict (technique declared):** an alert counts for an attack only if its rule declares one of the attack's ATT&CK techniques. For Suricata that's the rule's `mitre_technique_id` metadata, which about half of ET Open's rules carry. SentryWatch has always been scored this way.
- **Any alert:** an alert counts for an attack if it was raised during the attack and the attacker's address is its source **or** its destination. Some ET rules alert on the server's reply to the attacker, such as "Potential FTP Brute-Force attempt response".

Under both scores, every other alert is a false positive.

*Added 2026-12-15:* SentryWatch's attacks also have to be detected when each attack's time window is replayed alone through a fresh engine, so a detection resting on an earlier attack's traffic doesn't count ([why](evaluation/README.md#crediting-each-attack-with-its-own-detections-planned-2026-12-15)). Suricata's alerts come from one run over the whole recording, so its attacks aren't checked this way. That can only favour Suricata. Suricata's false positives are also broken down by its severity (1 = highest), because many ET rules are informational.

No hand-made mapping from Suricata rules to techniques is used. A mapping written after seeing which rules fired would grade the competitor by my own judgement.

### Speed

Both tools' throughput is reported on the same recording, with two caveats. The recordings are small (thousands of packets), so start-up dominates. Suricata loads 53,740 rules, SentryWatch about ten. Suricata's packet processing time is taken from its own log and reported separately from total run time.

**Added while building, before measuring:** the first trial gave Suricata about 6 s for 9,017 packets, mostly fixed start and stop costs. So speed is also measured on one larger file: the held-out SQL injection recording repeated 10 times with `lab/repeat_capture.py` (each copy shifted in time to follow the last). Each tool runs on it three times, and the middle time is reported.

### Expectations, written before scoring

- Suricata should catch more of the web attacks, and catch them in more ways: it reassembles TCP streams and parses HTTP, so it sees the login-form POST bodies SentryWatch misses.
- Suricata should be much faster per packet.
- SentryWatch may match it on scans and password guessing, because it was built and tuned for those on the same lab. That's a home advantage, not a fair win.
- Suricata will raise more alerts on normal traffic (informational rules such as curl and ping).
- Under the strict score, Suricata will look much worse than it is, because most of its rules declare no technique.

## Results (2026-12-14)

Full reports: `docs/evaluation/comparison-<recording>.md`.

*Updated 2026-12-15:* SentryWatch's brute-force detector now counts failed SSH logins inside a connection ([issue #18](https://github.com/Nana-K-Yentumey/SentryWatch/issues/18)), and the held-out SSH recording was added. Suricata ran on it with the same image, rules and settings as on the others.

### Attacks detected

| Recording | SentryWatch | Suricata, strict | Suricata, any alert |
|---|---|---|---|
| Development | 9 of 12 | 1 of 12 | 9 of 12 |
| Held-out | 4 of 6 | 0 of 6 | 4 of 6 |
| Held-out web | 5 of 5 | 1 of 5 | 4 of 5 |
| Held-out SQL injection | 4 of 4 | 4 of 4 | 4 of 4 |
| Spoofing | 3 of 3 | 0 of 3 | 2 of 3 |
| Held-out SSH | 4 of 4\* | 0 of 4 | 1 of 4 |
| **All** | **31 of 34** | **6 of 34** | **24 of 34** |

\* 3 of 4 in fact: the slow run is credited only because the previous attack's attempts were still in SentryWatch's 60 s window. Replayed on its own, it isn't detected.

SentryWatch's strict and any-alert scores are the same on every recording, so it has one column.

### Alerts on normal traffic

| | SentryWatch | Suricata (any-alert score) |
|---|---|---|
| False-positive alerts, all recordings | 2 | 123 |
| Share of alerts that point at a real attack | 29 of 31 (94%) | 60 of 183 (33%) |

SentryWatch's two false positives are the decoy scans in the spoofing recording, which Suricata also reports. On every recording, most of Suricata's false positives come from the same four rules:

- `ET INFO POSSIBLE Web Crawl using Curl`
- `GPL ICMP PING *NIX`
- `SURICATA Applayer Wrong direction first Data`
- `ET SCAN Potential SSH Scan`, raised by the office client's ordinary SSH logins

A team running Suricata would turn these off or tune them for its own network. No such tuning was done here, as the method says.

### Where each tool wins

| Attack | Caught by |
|---|---|
| Slow port scans (`-T1`, 20 s between probes) | **Suricata only.** SentryWatch's scan detector has a time window that slow scans fall outside, a documented miss. Suricata's alert comes from a single probe that one of its rules flags: a database port, or Remote Desktop on a non-standard port. |
| SSH password guessing, several threads | **Both.** SentryWatch counted too few connections until it learned to infer failed logins inside a connection (issue #18). |
| SSH password guessing, one thread or the OpenSSH client | **SentryWatch only.** Suricata's SSH rules count new connections, and these runs open too few: on the held-out SSH recording it caught only the password spray. |
| SSH password guessing below 10 attempts a minute | **Neither.** |
| Host sweeps (ICMP, ARP, TCP) | **SentryWatch only.** No enabled ET Open rule fired on them. |
| TCP connect scan of a port range | **SentryWatch only.** |
| Hand-written SQL injection (held-out web, spoofing) | **SentryWatch only.** No ET Open rule fired on these requests. |
| Web login password guessing | **Neither.** |

### Speed

On the held-out SQL injection recording repeated 10 times (321,350 packets):

| Tool | Runs (processing time) | Middle run | Throughput |
|---|---|---|---|
| SentryWatch | 190.4 s, 192.2 s, 189.1 s | 190.4 s | 1,688 packets/s |
| Suricata | 126.5 s, 77.6 s, 53.8 s | 77.6 s | 4,141 packets/s |

Suricata's total run times were 409.5 s, 261.3 s and 164.3 s, including loading and compiling 53,737 rules. Its times fell with each run, which suggests Docker Desktop's file cache warming up. That wasn't checked further.

Suricata here ran with one processing thread, every enabled rule and Docker Desktop on Windows, so this is far from its best. SentryWatch also has most of its time to win back: on the single recording, reading and parsing packets with Scapy alone runs at 2,386 packets/s, against 1,824 packets/s with detection. So about three-quarters of SentryWatch's time goes into Scapy, before any rule runs. Live capture uses the same parser, so a few thousand packets a second is its ceiling too.

### Against the expectations written before scoring

- **"Suricata should catch more of the web attacks":** wrong. Of the 14 web attacks (T1190), Suricata caught 12 under the any-alert score and SentryWatch caught 14. Suricata did detect the login-form POST attack, but so did SentryWatch, through one of the attack's 41 requests.
- **"Suricata should be much faster":** only partly true. It was 2.5 times faster in this setup, with wide variation between runs.
- **"SentryWatch may match it on scans and password guessing":** mixed. Each tool caught attacks the other missed.
- **"Suricata will raise more alerts on normal traffic":** right, 88 against 2.
- **"Under the strict score, Suricata will look much worse than it is":** right, 6 of 30 against 23 of 30.

### What this does and doesn't show

- **Home advantage:** SentryWatch was built in this lab, and its web rules were revised after the held-out web and SQL injection recordings were scored (see [DETECTION-HISTORY.md](DETECTION-HISTORY.md)). On those recordings it is scored on data it has seen. The cleanest comparison is the held-out recording (scored once, before any change) and the spoofing recording (made after every rule change). There SentryWatch detected 7 of 9 attacks and Suricata 6 of 9 (any-alert score), and they missed different ones.
- **Narrow attack set:** the lab's attacks are scans, password guessing and web attacks, the things SentryWatch was designed for. ET Open's main strengths, such as known malware traffic, exploit kits, phishing and command-and-control, never come up here.
- **Untuned Suricata:** Suricata ran with its rules as shipped and no tuning, which a real deployment would do first.
- **One person:** one person wrote the attacks, SentryWatch's rules and this comparison.
