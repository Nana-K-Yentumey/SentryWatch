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

Under both scores, every other alert is a false positive. Suricata's false positives are also broken down by its severity (1 = highest), because many ET rules are informational.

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
