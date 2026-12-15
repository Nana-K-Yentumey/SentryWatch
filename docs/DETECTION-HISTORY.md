# Detection History

How each detection was planned, changed and scored, in order. Plans, thresholds and patterns were committed before the code was written and before any scoring, and this file keeps them as they were written, including the reasons for every later change. The current state of each detection is in [DETECTIONS.md](DETECTIONS.md).

## Behaviour detectors

### How these thresholds were set

*The parameters this refers to are now described in [DETECTIONS.md](DETECTIONS.md); they haven't changed.*

The parameters below were written down and committed **before** the detectors were implemented or run on any recording. They come from what normal clients and common attack tools do, not from tuning against the lab. The lab's normal-traffic schedule (`lab/scripts/benign.sh`) was known when they were chosen.

Detectors are developed against the standard recording (`lab/captures/baseline`). The held-out recording (`lab/captures/holdout`) uses different tools, speeds and thread counts, and is scored once, afterwards. Any change to a parameter after this point is listed under [Changes](#changes) with its reason.

All times are packet capture times, so live capture and replay give the same results.

### Changes

#### 1. Repeat while an attack continues, instead of a 300 s silence (2026-12-12)

**Before:** after firing, each detector stayed silent for 300 s for the same source and target.

**After:** each detector fires again at most once per window (10 s for scans and sweeps, 60 s for brute force) while the behaviour continues. The engine already folds a detection into the open alert when it arrives within 60 s of the alert's last one, so an ongoing incident is still one alert whose count keeps growing.

**Why:** on the held-out recording, a second port scan (`port_scan_range`) started 15 s after the first, during the silent period, and produced no detection at all. The design intent was always that an ongoing incident keeps updating its alert, not that it goes quiet. Thresholds and windows are unchanged.

**Effect on the held-out check:** the held-out recording had been scored once before this change ([behaviour-holdout.md](evaluation/behaviour-holdout.md) at commit `be10383`), so scores after this change are no longer on unseen data. Both sets of numbers are kept.

#### 2. Count ARP requests as host-sweep probes (2026-12-13)

**Before:** the host sweep detector counted ICMP echo requests and TCP SYNs, so it only saw IP traffic.

**After:** it also counts ARP requests ("who has 172.28.0.7?") as probes of the address asked about. The threshold, window and per-/24 grouping are unchanged: 10 or more distinct addresses in one /24 within 10 s.

**Why:** on the development recording, `nmap` pinged 254 addresses, but only 4 ping packets reached the wire. A machine has to resolve a local address over ARP before it can send an IP packet to it, and addresses with no host never answer. So a sweep of the *local* subnet is visible almost only as ARP, whatever probe the tool is set to use. Both lab sweeps (ICMP and TCP SYN) were missed for this reason, and the ARP-only sweep is invisible by design.

**Details:**

- **Requests only:** replies are answers, not probes.
- **Ignored requests:**
  - *ARP probes*, whose sender address is `0.0.0.0`: a host checking that its own address is free before using it.
  - *Gratuitous ARP*, where the sender asks for its own address: a host announcing itself.
- **Content rules see no ARP:** they describe IP traffic, and a rule with protocol `any` would otherwise match every ARP packet.
- **Spoofable, so never grounds for blocking:** an ARP request's sender address is no more trustworthy than a ping's. Host sweep detections already rest on unestablished traffic and are never grounds for blocking.
- **Live capture needs a wider filter:** the live capture filter is `ip`, which drops ARP before it reaches the engine. It has to include ARP when the behaviour detectors move into the live engine.

**Effect on the held-out check:** the held-out recording has already been scored, so this change is checked on seen data. Its numbers will be reported as such.

### Brute force: password attempts inside SSH connections (planned 2026-12-15)

**Why:** the brute-force detector counts completed connections, but SSH allows several password attempts on one connection. On the development recording, hydra tried 40 passwords over 9 connections in 51 s and wasn't detected ([issue #18](https://github.com/Nana-K-Yentumey/SentryWatch/issues/18)).

**What it's based on:** only the SSH connections in the development recording (`lab/captures/baseline`), which has already been scored. A new held-out recording (`lab/captures/holdout-ssh`) is made alongside this plan and stays unscored until the change is built. It uses other thread counts, a password spray, the OpenSSH client instead of hydra's libssh, and slowed-down guessing. Its normal traffic adds SSH use that could look like guessing: a mistyped password, a deploy script's quick connections, and a longer session.

**What the development recording shows:** the key exchange that sets up encryption ends with a NEWKEYS message, still in cleartext. After it everything is encrypted, but the sizes stay visible:
- **A failed password:** the client sends a request and the server answers with the same 52-byte packet every time, after a pause of about 2 to 4 seconds. Each hydra connection got five of these before the server disconnected it.
- **A successful login** (the office client, every 60 s): the server's answer to the password is a different size, and a session follows.

The server answers every failure with the same message, which lists the login methods still allowed. On one connection that message always encrypts to the same size, whatever the cipher.

**Planned change:**

1. **Encrypted phase:** on each completed connection to port 22, the detector finds the client's NEWKEYS message and looks only at server data packets after it.
2. **The failure reply:** a run of same-sized server packets, starting at the server's second or third packet after NEWKEYS. The server's first packet only accepts the client's request to start authentication. A run may start at the third because a server can send one extra message first.
3. **Counting:** each repeat in the run counts as one failed attempt. The first packet of the run isn't counted, because it often answers a "none" request: a client asking which methods are allowed, not a guess.
4. **Stopping:** counting stops for good on that connection at the first server packet of a different size. That is a success followed by a session, or the server disconnecting.
5. **The threshold:** it counts *login attempts* instead of connections. Each completed connection still counts as one attempt, on every login port, and on SSH each inferred failure adds one. The threshold, window and repeat stay as they are: 10 attempts to one login port on one host within 60 s.

On the development recording this counts each hydra connection as six attempts, which is how many passwords hydra sent on it. A successful login still counts as one.

**What stays the same:**
- **No spoofing:** only completed connections are followed, so a spoofed source still can't trigger it, and the detection stays safe grounds for automatic blocking.
- **Other protocols:** FTP, Telnet and RDP are counted as before. FTP's cleartext `530` replies could be counted too, but FTP password guessing is already detected, so that is left out of this change.

**Expected limits:**
- **Sizes only:** the count rests on packet sizes, not on reading the messages. A server that adds a message before the failure replies, or a client that merges messages into one TCP segment, can hide failures. That gives a miss, not a false alarm.
- **Rejected keys count as failures:** a client that offers several SSH keys the server rejects gets one failure reply per key. The SSH server counts those against its own limit (`MaxAuthTries`) too.
- **Slow guessing** below 10 attempts a minute is still missed.

#### Change to the plan: a reply counts only after a client packet (2026-12-15, during the build, before scoring)

**Before:** every repeat in the run of same-sized server packets counted as a failed attempt.

**After:** a repeat counts only if the client sent data since the server's previous packet.

**Why:** a retransmitted failure reply, or a second same-sized message from the server, would otherwise count as another attempt. Found while writing the tests, not from any recording's results.

#### Results as planned (2026-12-15)

Scored once on the unseen held-out SSH recording, and on the development, held-out and spoofing recordings ([summary](evaluation/README.md#brute-force-attempts-inside-ssh-connections)):

- **Development:** `ssh_bruteforce` is detected 7 s in. No new false alarms.
- **Held-out SSH:** the scorer counts 4 of 4 attacks as detected, up from 2 of 4. The office client's mistyped passwords, deploy script and longer sessions raised no alerts.
- **Two of those four aren't real detections:**
  - **`ssh_bruteforce_slow`** is credited only because the 60 s window still held attempts from the previous attack, which ended 16 s before it started. On its own it peaks at 7 counted attempts in 60 s, below the threshold, as expected for slow guessing.
  - **`ssh_bruteforce_1_thread`** tried about 8 passwords a minute, also below the threshold. It was caught only because of double counting, below.
- **Double counting:** a connection counts as one attempt, and the failure reply to its first password counts as another. A client that tries one password per connection and then closes, such as the OpenSSH client or hydra's password spray, is counted twice: the OpenSSH run's 20 passwords counted as 40 attempts. On hydra's connections in the development recording, the server disconnected after the last password instead of replying, which hid the double count.

#### Change after scoring: the first failure is the connection's own attempt (2026-12-15)

**Before:** each completed connection counted as one attempt, and each failed login inferred inside it added one.

**After:** the first failed login on a connection is the attempt the connection already counts. Each further one adds one. A connection with five failed passwords counts as five attempts, and one with a single wrong password counts as one.

**Why:** the double counting found on the held-out SSH recording, above. It made the detector count twice for any client that tries one password per connection, so the threshold acted like 5 passwords a minute for them instead of 10. The threshold, window and repeat are unchanged.

**Effect on the held-out check:** the held-out SSH recording has been scored, so results after this change are on seen data. The numbers as planned are kept alongside them.

#### Results after the fix (2026-12-15)

Scored on all six recordings ([summary](evaluation/README.md#brute-force-attempts-inside-ssh-connections)):

- **Detected:** SSH password guessing on the development recording (11.2 s), the held-out recording's 2-thread run (17.6 s), and on the held-out SSH recording hydra with one thread, the password spray and the OpenSSH client. Each is also detected when replayed on its own.
- **One thread is a real detection:** hydra averaged about 8 passwords a minute, but in bursts of 6 on one connection with a pause of about 30 s between them. The 60 s window ending at the alert holds 11 passwords, 10 of them counted.
- **Slow guessing stays a miss,** as planned. The scorer still credits it, with the previous attack's attempts. (Later the same day, the scorer was changed to credit each attack only with its own detections, and it now counts as missed: [details](evaluation/README.md#crediting-each-attack-with-its-own-detections-planned-2026-12-15).)
- **No new false alarms** on any recording, including the held-out SSH recording's mistyped passwords, deploy script and longer sessions. Each mistyped password counts as one attempt.

## Content rules

Content rules match the bytes of a single packet. The baseline and v2 evaluations show they have three problems:

- **Encoding defeats them.** Browsers and attack tools URL-encode payloads (`%3Cscript%3E`), and the rules only match raw text. The SQL injection rule never fired on any of `sqlmap`'s 45 requests, and the XSS and command-injection attacks were missed.
- **They match keywords instead of attack structure.** The SQL rule's only matches in both recordings are a harmless menu search ("select from the menu").
- **Port-only rules alert on any traffic to a port.** The Telnet, RDP, SMB, DNS and FTP rules fire on scan probes and on normal use. `FTP Login Attempt` alone matched about 250 packets per recording.

The changes below were written down and committed **before** the rules were changed or scored. A held-out recording of web attacks with different payloads and evasions (`lab/captures/holdout-web`) was made at the same time and is scored once, afterwards.

**Limitation:** the same person wrote the held-out attacks and these patterns, knowing which *kinds* of evasion the held-out set uses. To keep the check meaningful, the patterns handle general evasion classes (encoding, comments used as spaces, letter case) rather than the specific held-out payloads, and every result is reported. This check is still weaker than the behaviour detectors' held-out check.

### Planned changes (2026-12-13)

#### 1. Web rules see the decoded HTTP request

The four web-attack rules (SQL injection, XSS, directory traversal, command injection) get `"applies_to": "http_request"`. For these rules only:

- **Request packets only:** a packet is checked only if its payload starts an HTTP request (`GET`, `POST`, `PUT`, `DELETE`, `HEAD`, `OPTIONS` or `PATCH`, then a space) and it is sent to one of the rule's ports.
- **Decoded first:** before matching, the request is URL-decoded **twice** (catching double encoding), `+` becomes a space, and SQL comments (`/*…*/`) become spaces, because tools use them in place of spaces. Matching ignores letter case.
- **Raw text is never matched,** so one payload can't match twice in two forms.

#### 2. Patterns match attack structure

| Rule | New pattern (matched on the decoded request, ignoring case) |
|---|---|
| SQL injection | `['"]\s*(or\|and)\s+['"]?\w+['"]?\s*(=\|like)\s*['"]?\w+` (quote-broken tautology) **or** `\bunion\s+(all\s+)?select\b` **or** `;\s*(drop\|delete\|insert\|update\|alter\|create\|exec)\s` (stacked query) **or** `['"]\s*(--\|#)` (quote then comment) **or** `\b(sleep\|benchmark\|pg_sleep)\s*\(\|\bwaitfor\s+delay\b` (time-based) **or** `\b(and\|or)\s+\d+\s*=\s*\d+` (boolean) |
| XSS | `<\s*script\b` **or** `<[^>]*\son[a-z]+\s*=` (event handler inside a tag) **or** `javascript\s*:` |
| Directory traversal | `\.\.[/\\]` **or** `/etc/(passwd\|shadow)\b` **or** `\bwin\.ini\b` |
| Command injection | `([;\|&\n` + "`" + `]\|\$\()\s*(\$\{ifs\}\s*)?(cat\|id\|whoami\|uname\|wget\|curl\|nc\|ncat\|bash\|sh\|python\|perl)\b` (separator then a command) **or** `\$\{ifs\}` **or** `/dev/tcp/` |

"Select from the menu", "delete from my order" and "drop my table reservation" contain SQL words but none of these structures.

#### 3. Port-only rules become opt-in policy checks

`Telnet Access Attempt`, `RDP Connection Attempt`, `SMB Connection Attempt`, `FTP Login Attempt`, `HTTP Basic Auth Detection` and `DNS Zone Transfer` are **switched off by default** and kept as opt-in policy checks:

- **Telnet, RDP, SMB, FTP, Basic Auth:** they report that a protocol or authentication method is in use, which can matter for a policy (for example "no cleartext logins"), but it isn't an attack. Scans that touch these ports are reported by the port scan detector, and FTP password guessing by the brute-force detector.
- **DNS Zone Transfer:** this rule only checks for TCP port 53, which normal DNS also uses. A real zone-transfer check needs to read the DNS query type, which the current text-based matching can't do.

#### 4. Rules declare their ATT&CK techniques

Each rule file entry gets `attck_ids`. The live engine stores them on alerts, the dashboard links them, and the evaluation uses them, replacing the separate table in `app/evaluation/rule_techniques.py`.

| Rule | ATT&CK |
|---|---|
| SQL injection, XSS, directory traversal | T1190 |
| Command injection | T1190, T1059.004 |
| Reverse shell | T1059.004 |
| Nmap service detection | T1046 |

#### Known limits after these changes

- **Each packet is checked on its own:** a request split across TCP segments, or a form body sent in a later packet, is only checked for the part in the request packet.
- **HTTPS is invisible.** Payload rules see nothing in encrypted traffic.
- **Some encodings still get through:** for example `%u` Unicode escapes, overlong UTF-8, and HTML entities.

### Changes to the plan

#### 1. Command names followed by `=` don't count (2026-12-13, during the build, before scoring)

**Before:** the planned command-injection pattern treated `&` as a command separator, so a normal query string like `?a=1&id=5` would match: `&`, then `id`, a Unix command name.

**After:** a command name followed by `=` doesn't count, because there it is a parameter name. The pattern gains `(?!\s*=)` after the command name.

**Why:** found while reviewing the pattern before building it, not from any recording's results. Neither lab recording contains such a query string, so evaluation would never have shown it.

### Results (2026-12-13)

Built as planned, with the one change above. Scored before and after on all three recordings ([evaluation summary](evaluation/README.md#content-rules-phase-4)):

- **No false positives on any recording,** down from 20, 16 and 4.
- **Attacks detected:** 9 of 12 on the development recording, 4 of 6 held-out, and 5 of 5 held-out web.
- **The weak spot:** per request, SQL injection detection caught only 43 of about 163 tampered `sqlmap` requests (26%). Structures such as `") AND (SELECT`, `BETWEEN`, `ORDER BY`, `CASE WHEN` and `RLIKE` aren't covered. The patterns weren't adjusted after seeing this, because that would tune them to the held-out data. A further change needs its own plan and a fresh held-out recording.

### SQL injection, second revision (planned 2026-12-14)

**Why:** with the first revision, the tampered `sqlmap` run had 43 of its 171 requests (25%) caught. The attack still counted as detected only because `sqlmap` sends so many requests. Evaluation reports now show requests caught per attack, so that gap is visible in every report.

**What it's based on:** only the requests the first revision misses in recordings that have **already been scored**, the development recording and the held-out web recording. A new held-out recording (`lab/captures/holdout-sqli`) was made first and stays unscored until this revision is built. It uses `sqlmap` techniques, evasions and an injection point (a POST body) the others don't, hand-written payloads in other structures, and its own SQL-like harmless searches. Structures known to appear only in that recording (for example `HAVING` and `ASCII(SUBSTRING(…))`) are deliberately **not** added, so the recording still tests how well the patterns generalise.

**Changes to the SQL injection pattern** (decoded request, letter case ignored):

| Part | Pattern | Catches, from the seen misses |
|---|---|---|
| Boolean, widened | `\b(and\|or)\s+\(*\s*\d+\s*=\s*\d+` (replaces the old boolean part; now allows brackets) | `AND (4520=4520` |
| Subquery in a condition | `(\b(and\|or\|r?like\|regexp\|in)\b\|[=,]\|\|\|)\s*\(+\s*select\b` | `AND (SELECT …`, `RLIKE (SELECT …`, `,(SELECT …`, `\|\|(SELECT …` |
| CASE WHEN comparison | `\bcase\s+when\s*\(?\s*\w+\s*(=\|<\|>\|\s+between\b)` | `(CASE WHEN 4520=4243 THEN …` |
| Numeric BETWEEN | `\b(and\|or)\s+\(*\s*\d+\s+between\s+\d+\s+and\s+\d+` | `AND 5325 BETWEEN 5325 AND 5325` |
| ORDER BY probing | `\border\s+by\s+\d+\s*(--\|#)` | `') ORDER BY 1#` |
| Error-based functions | `(extractvalue\|updatexml\|xmltype)\s*\(\|\bctxsys\.drithsx\b` | `AND EXTRACTVALUE(…`, `XMLType(…`, `CTXSYS.DRITHSX.SN(…` |
| Quote and bracket closed before AND/OR | `['"]\s*\)+\s*(and\|or)\s+\(*\s*['"\d]` | `') AND ('wQXn'='wQXn` |

The other parts of the first revision stay as they are.

**Expected limits:**
- **Plain values can't be caught:** `sqlmap` also sends the parameter's original value (`q=soup`) and random numbers, so even a perfect rule can't catch every request.
- **The POST body test:** if a client sends the headers and body in separate packets, the body isn't checked. The login-form scenario tests this.

#### Change: XSS event handlers after a slash (2026-12-14)

**Before:** the XSS rule required whitespace before an event handler inside a tag, so `<svg/onload=alert(1)>` was missed. Browsers accept a slash there.

**After:** a slash counts too (`<[^>]*[\s/]on[a-z]+\s*=`).

**Why:** found while listing per-request results on the development recording, which has already been scored. No held-out data was used.

#### Results (2026-12-14)

Built as planned. Scored on all four recordings ([summary](evaluation/README.md#sql-injection-second-revision)):

- **On the unseen held-out SQL injection recording,** `sqlmap` requests caught rose from about 40% to 97–99%, with no false positives.
- **Still missed:**
  - POST bodies sent in a separate packet (needs stream reassembly).
  - Four hand-written structures that only the held-out set contains: `'/*`, `||` comparisons, `HAVING`, and `ASCII(SUBSTRING(…))`.
