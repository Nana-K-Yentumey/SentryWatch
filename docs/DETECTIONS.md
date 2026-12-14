# Behaviour Detections

SentryWatch's original rules judge each packet on its own. That works for payload content, but scans, sweeps and brute force are *patterns over time*: a single SYN packet or ping is normal. The baseline evaluation ([evaluation/baseline.md](evaluation/baseline.md)) shows the cost: the per-packet ping rule alone raised 60 false alerts, and the scan and brute-force rules fire on ordinary connections.

The detectors below replace those per-packet rules. Each one keeps a little state per source and fires when behaviour crosses a threshold within a time window.

## Where they run

The live engine runs these detectors on every captured packet, and so do `replay` and `evaluate` (`--engine v2`, the default). They appear in the rules list as built-in detectors of kind `behaviour`: they can be switched on or off there, but their logic and thresholds are set in code. Each alert records the detector's ATT&CK technique and its evidence, refreshed while the attack continues.

The three per-packet rules they replace (`ICMP Ping Sweep`, `TCP SYN Scan Detection`, `SSH Brute Force Attempt`) are switched off, but kept so their history stays visible. Live capture includes ARP, which the host sweep detector needs.

## How these thresholds were set

The parameters below were written down and committed **before** the detectors were implemented or run on any recording. They come from what normal clients and common attack tools do, not from tuning against the lab. The lab's normal-traffic schedule (`lab/scripts/benign.sh`) was known when they were chosen.

Detectors are developed against the standard recording (`lab/captures/baseline`). The held-out recording (`lab/captures/holdout`) uses different tools, speeds and thread counts, and is scored once, afterwards. Any change to a parameter after this point is listed under [Changes](#changes) with its reason.

All times are packet capture times, so live capture and replay give the same results.

## Connection tracking

The scan and brute-force detectors need to know whether a TCP connection actually completed its handshake.

- **What's tracked:** each TCP connection, keyed by client address and port and server address and port. A connection is only created by a SYN without ACK; packets for unknown connections create no state, so a flood of stray ACKs can't fill the table.
- **States:** *attempted* (SYN seen), *answered* (SYN-ACK seen), *established* (the client's ACK after the SYN-ACK), *reset* or *closed*.
- **Capacity:** at most 65,536 connections. When full, the least recently seen connection is evicted and the eviction is counted, because an attacker can try to exhaust an IDS's memory with fake connection attempts. Connections idle for more than 300 s are dropped.
- **Why "established" matters:** completing a handshake needs replies to reach the source, so a spoofed source address can't establish a connection. Detections that require established connections are safe grounds for automatic blocking; detections built on bare SYNs or pings are not. [RESPONSE.md](RESPONSE.md) has the blocking rules built on this, and how automatic blocking could be abused.

## Port scan

**ATT&CK:** T1046 Network Service Discovery

**Fires when** one source sends connection attempts (SYN without ACK) to **15 or more distinct TCP ports on the same destination host within 10 seconds**, and **no more than half** of those attempts became established connections.

- **Why 15 ports in 10 s:** a normal client talks to a handful of services on a host (web, SSH, mail, a database) and reuses them. Fifteen different ports on one host in ten seconds is far outside that, while common scanners probe hundreds of ports per second at default speed.
- **Why the half-established condition:** a client that really uses many services on a host completes its connections. A scan mostly hits closed ports, which answer with RST or nothing. Full connect scans (`nmap -sT`) complete handshakes only on the few open ports, so they still qualify.
- **Repeat alerts:** while the scan continues, the detector fires again at most every 10 s; the engine folds these repeats into the same alert. (Changed, see [Changes](#changes).)
- **Evidence:** number of distinct ports, window, share of established attempts, and up to 10 example ports.
- **Known misses:**
  - Slow scans below 15 ports per 10 s (for example `nmap --scan-delay`, or `-T1`/`-T2`). This is tested and expected.
  - Scans split across many source addresses.
  - UDP scans, which aren't covered.
- **Possible false positives:** vulnerability scanners and monitoring tools that check many ports by design. These should be allowlisted rather than raising the threshold.

## Host sweep

**ATT&CK:** T1018 Remote System Discovery

**Fires when** one source sends an ICMP echo request, a TCP SYN or an ARP request to **10 or more distinct hosts in the same /24 network within 10 seconds**. ARP requests were added in [change 2](#changes): a sweep of the local network is resolved over ARP before any IP packet is sent.

- **Why 10 hosts in 10 s:** an administrator checks a few known hosts by hand; discovery tools walk whole address ranges.
- **Why per /24 network:** browsing the web opens connections to many different servers within seconds, but they're spread across the internet. Ten hosts in the *same* /24 in ten seconds looks like walking a range.
- **Repeat alerts:** while the sweep continues, the detector fires again at most every 10 s. (Changed, see [Changes](#changes).)
- **Evidence:** number of distinct hosts, the /24 network, window, and up to 10 example hosts.
- **Known misses:**
  - Slow sweeps below 10 hosts per 10 s.
  - Sweeps spread thinly across many networks.
- **Possible false positives:** monitoring systems that ping every host regularly. Allowlist them.

## Brute force

**ATT&CK:** T1110.001 Password Guessing

**Fires when** one source completes **10 or more TCP connections to the same login port on the same host within 60 seconds**. Login ports: 21 (FTP), 22 (SSH), 23 (Telnet), 3389 (RDP).

- **Why count established connections:** each completed connection is a real login opportunity. This works for encrypted protocols such as SSH, because it counts connections instead of reading them, and a spoofed source can't complete handshakes.
- **Why 10 in 60 s:** a person logs in a few times an hour. Password-guessing tools open a new connection every few seconds or faster, usually with several threads.
- **Repeat alerts:** while the guessing continues, the detector fires again at most every 60 s. (Changed, see [Changes](#changes).)
- **Evidence:** number of connections, port, window.
- **Known misses:**
  - Slow guessing below 10 connections a minute.
  - Guessing spread across many source addresses.
  - Tools that try many passwords per connection, since SSH allows several attempts each time.
  - Web login forms, which run on ordinary web ports where many connections are normal. That needs content inspection instead.
- **Possible false positives:** automation that opens many SSH connections quickly, such as configuration management tools. Allowlist them.

## Changes

### 1. Repeat while an attack continues, instead of a 300 s silence (2026-12-12)

**Before:** after firing, each detector stayed silent for 300 s for the same source and target.

**After:** each detector fires again at most once per window (10 s for scans and sweeps, 60 s for brute force) while the behaviour continues. The engine already folds a detection into the open alert when it arrives within 60 s of the alert's last one, so an ongoing incident is still one alert whose count keeps growing.

**Why:** on the held-out recording, a second port scan (`port_scan_range`) started 15 s after the first, during the silent period, and produced no detection at all. The design intent was always that an ongoing incident keeps updating its alert, not that it goes quiet. Thresholds and windows are unchanged.

**Effect on the held-out check:** the held-out recording had been scored once before this change ([behaviour-holdout.md](evaluation/behaviour-holdout.md) at commit `be10383`), so scores after this change are no longer on unseen data. Both sets of numbers are kept.

### 2. Count ARP requests as host-sweep probes (2026-12-13)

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

# Content Rules

Content rules match the bytes of a single packet. The baseline and v2 evaluations show they have three problems:

- **Encoding defeats them.** Browsers and attack tools URL-encode payloads (`%3Cscript%3E`), and the rules only match raw text. The SQL injection rule never fired on any of `sqlmap`'s 45 requests, and the XSS and command-injection attacks were missed.
- **They match keywords instead of attack structure.** The SQL rule's only matches in both recordings are a harmless menu search ("select from the menu").
- **Port-only rules alert on any traffic to a port.** The Telnet, RDP, SMB, DNS and FTP rules fire on scan probes and on normal use. `FTP Login Attempt` alone matched about 250 packets per recording.

The changes below were written down and committed **before** the rules were changed or scored. A held-out recording of web attacks with different payloads and evasions (`lab/captures/holdout-web`) was made at the same time and is scored once, afterwards.

**Limitation:** the same person wrote the held-out attacks and these patterns, knowing which *kinds* of evasion the held-out set uses. To keep the check meaningful, the patterns handle general evasion classes (encoding, comments used as spaces, letter case) rather than the specific held-out payloads, and every result is reported. This check is still weaker than the behaviour detectors' held-out check.

## Planned changes (2026-12-13)

### 1. Web rules see the decoded HTTP request

The four web-attack rules (SQL injection, XSS, directory traversal, command injection) get `"applies_to": "http_request"`. For these rules only:

- **Request packets only:** a packet is checked only if its payload starts an HTTP request (`GET`, `POST`, `PUT`, `DELETE`, `HEAD`, `OPTIONS` or `PATCH`, then a space) and it is sent to one of the rule's ports.
- **Decoded first:** before matching, the request is URL-decoded **twice** (catching double encoding), `+` becomes a space, and SQL comments (`/*…*/`) become spaces, because tools use them in place of spaces. Matching ignores letter case.
- **Raw text is never matched,** so one payload can't match twice in two forms.

### 2. Patterns match attack structure

| Rule | New pattern (matched on the decoded request, ignoring case) |
|---|---|
| SQL injection | `['"]\s*(or\|and)\s+['"]?\w+['"]?\s*(=\|like)\s*['"]?\w+` (quote-broken tautology) **or** `\bunion\s+(all\s+)?select\b` **or** `;\s*(drop\|delete\|insert\|update\|alter\|create\|exec)\s` (stacked query) **or** `['"]\s*(--\|#)` (quote then comment) **or** `\b(sleep\|benchmark\|pg_sleep)\s*\(\|\bwaitfor\s+delay\b` (time-based) **or** `\b(and\|or)\s+\d+\s*=\s*\d+` (boolean) |
| XSS | `<\s*script\b` **or** `<[^>]*\son[a-z]+\s*=` (event handler inside a tag) **or** `javascript\s*:` |
| Directory traversal | `\.\.[/\\]` **or** `/etc/(passwd\|shadow)\b` **or** `\bwin\.ini\b` |
| Command injection | `([;\|&\n` + "`" + `]\|\$\()\s*(\$\{ifs\}\s*)?(cat\|id\|whoami\|uname\|wget\|curl\|nc\|ncat\|bash\|sh\|python\|perl)\b` (separator then a command) **or** `\$\{ifs\}` **or** `/dev/tcp/` |

"Select from the menu", "delete from my order" and "drop my table reservation" contain SQL words but none of these structures.

### 3. Port-only rules become opt-in policy checks

`Telnet Access Attempt`, `RDP Connection Attempt`, `SMB Connection Attempt`, `FTP Login Attempt`, `HTTP Basic Auth Detection` and `DNS Zone Transfer` are **switched off by default** and kept as opt-in policy checks:

- **Telnet, RDP, SMB, FTP, Basic Auth:** they report that a protocol or authentication method is in use, which can matter for a policy (for example "no cleartext logins"), but it isn't an attack. Scans that touch these ports are reported by the port scan detector, and FTP password guessing by the brute-force detector.
- **DNS Zone Transfer:** this rule only checks for TCP port 53, which normal DNS also uses. A real zone-transfer check needs to read the DNS query type, which the current text-based matching can't do.

### 4. Rules declare their ATT&CK techniques

Each rule file entry gets `attck_ids`. The live engine stores them on alerts, the dashboard links them, and the evaluation uses them, replacing the separate table in `app/evaluation/rule_techniques.py`.

| Rule | ATT&CK |
|---|---|
| SQL injection, XSS, directory traversal | T1190 |
| Command injection | T1190, T1059.004 |
| Reverse shell | T1059.004 |
| Nmap service detection | T1046 |

### Known limits after these changes

- **Each packet is checked on its own:** a request split across TCP segments, or a form body sent in a later packet, is only checked for the part in the request packet.
- **HTTPS is invisible.** Payload rules see nothing in encrypted traffic.
- **Some encodings still get through:** for example `%u` Unicode escapes, overlong UTF-8, and HTML entities.

## Changes to the plan

### 1. Command names followed by `=` don't count (2026-12-13, during the build, before scoring)

**Before:** the planned command-injection pattern treated `&` as a command separator, so a normal query string like `?a=1&id=5` would match: `&`, then `id`, a Unix command name.

**After:** a command name followed by `=` doesn't count, because there it is a parameter name. The pattern gains `(?!\s*=)` after the command name.

**Why:** found while reviewing the pattern before building it, not from any recording's results. Neither lab recording contains such a query string, so evaluation would never have shown it.

## Results (2026-12-13)

Built as planned, with the one change above. Scored before and after on all three recordings ([evaluation summary](evaluation/README.md#content-rules-phase-4)):

- **No false positives on any recording,** down from 20, 16 and 4.
- **Attacks detected:** 9 of 12 on the development recording, 4 of 6 held-out, and 5 of 5 held-out web.
- **The weak spot:** per request, SQL injection detection caught only 43 of about 163 tampered `sqlmap` requests (26%). Structures such as `") AND (SELECT`, `BETWEEN`, `ORDER BY`, `CASE WHEN` and `RLIKE` aren't covered. The patterns weren't adjusted after seeing this, because that would tune them to the held-out data. A further change needs its own plan and a fresh held-out recording.

## SQL injection, second revision (planned 2026-12-14)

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

### Change: XSS event handlers after a slash (2026-12-14)

**Before:** the XSS rule required whitespace before an event handler inside a tag, so `<svg/onload=alert(1)>` was missed. Browsers accept a slash there.

**After:** a slash counts too (`<[^>]*[\s/]on[a-z]+\s*=`).

**Why:** found while listing per-request results on the development recording, which has already been scored. No held-out data was used.

### Results (2026-12-14)

Built as planned. Scored on all four recordings ([summary](evaluation/README.md#sql-injection-second-revision)):

- **On the unseen held-out SQL injection recording,** `sqlmap` requests caught rose from about 40% to 97–99%, with no false positives.
- **Still missed:**
  - POST bodies sent in a separate packet (needs stream reassembly).
  - Four hand-written structures that only the held-out set contains: `'/*`, `||` comparisons, `HAVING`, and `ASCII(SUBSTRING(…))`.
