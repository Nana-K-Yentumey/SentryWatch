# Detections

What SentryWatch detects and how: one section per detection, with its logic, ATT&CK technique, parameters, false-positive sources, known evasions and tests. How each was planned, changed and scored over time is in [DETECTION-HISTORY.md](DETECTION-HISTORY.md); the measured results are in [EVALUATION.md](EVALUATION.md).

## At a glance

| Detection | Kind | ATT&CK | Severity | Fires when |
|---|---|---|---|---|
| [Port scan](#port-scan) | Behaviour | T1046 | medium | 15+ ports on one host in 10 s, mostly not established |
| [Host sweep](#host-sweep) | Behaviour | T1018 | medium | 10+ hosts in one /24 probed in 10 s (ICMP, TCP SYN or ARP) |
| [Brute force](#brute-force) | Behaviour | T1110.001 | high | 10+ login attempts to one login port in 60 s, including failed SSH logins inside a connection |
| [SQL Injection Attempt](#web-attack-rules) | Content | T1190 | critical | SQL injection structure in a decoded HTTP request |
| [XSS Attempt Detection](#web-attack-rules) | Content | T1190 | high | Script tag, event handler or `javascript:` in a decoded request |
| [Directory Traversal Attempt](#web-attack-rules) | Content | T1190 | high | `../`, `/etc/passwd` or `win.ini` in a decoded request |
| [Shell Command Injection](#web-attack-rules) | Content | T1190, T1059.004 | critical | A command separator followed by a shell command in a decoded request |
| [Nmap Service Detection](#nmap-service-detection) | Content | T1046 | medium | Nmap's service-probe strings in a packet |
| [Reverse Shell Detection](#reverse-shell-detection) | Content | T1059.004 | critical | Shell or reverse-shell command strings in a packet |

Also in the rule files, switched off by default: six [opt-in policy checks](#opt-in-policy-checks) and the three [per-packet rules the behaviour detectors replaced](#replaced-per-packet-rules).

## Where they run

- **Every packet:** the live engine runs every enabled detection on every captured packet. `replay`, `evaluate` and `load-capture` run the same code on recordings.
- **On or off from the dashboard:** behaviour detectors appear in the rules list as built-in detectors of kind `behaviour`, which can be switched on or off there. Their logic and parameters are set in code (`backend/app/detection/behaviour.py`).
- **Rule files:** content rules live in `backend/app/signatures/` and can be edited from the dashboard.
- **On every alert:** the detection's ATT&CK techniques and its evidence.
- **Packet time:** all windows use packet capture time, so live capture and replay give the same results.

## Connection tracking

The scan and brute-force detectors need to know whether a TCP connection actually completed its handshake.

- **What's tracked:** each TCP connection, keyed by client address and port and server address and port. Only a SYN without ACK creates a connection. Packets for unknown connections create no state, so a flood of stray ACKs can't fill the table.
- **States:** *attempted* (SYN seen), *answered* (a SYN-ACK that acknowledges the SYN), *established* (the client's ACK of that SYN-ACK), *reset* or *closed*.
- **Sequence numbers are checked:** each side of a handshake picks an initial sequence number, and the other side has to acknowledge it plus one. A connection only counts as established when the client's ACK acknowledges the number in the server's SYN-ACK. If two SYN-ACKs for one connection disagree, someone has answered in the server's name, and the connection never counts as established.
- **Capacity:** at most 65,536 connections. When full, the least recently seen connection is evicted and the eviction is counted, because an attacker can try to exhaust an IDS's memory with fake connection attempts. Connections idle for more than 300 s are dropped.
- **Why "established" matters:** completing a handshake needs replies to reach the source. A spoofed source never sees the server's SYN-ACK, so it can only guess the number its ACK has to acknowledge, one chance in about four billion per try. Automatic blocking is only allowed on detections from established connections ([RESPONSE.md](RESPONSE.md)).
- **Limit:** an attacker who can inject packets claiming to come from the server onto the sensor's own link could forge both sides of a handshake. A sensor on the attacked server doesn't see such packets, because they're addressed to the forged client, not to the server.
- **Tests:** `backend/tests/test_detection/test_connections.py`, and `test_forged_handshakes_never_get_their_address_blocked` in `test_detector_response.py`.

## Behaviour detectors

Each keeps a little state per source and fires when behaviour crosses a threshold within a time window. While the behaviour continues, a detector fires again at most once per window, and the engine folds the repeats into the same alert, so one ongoing incident is one alert whose count and evidence keep updating.

- **Bounded state:** each detector holds each item (a port, a host, a login attempt) once, with the last time it was seen, so a flood of packets to the same few targets doesn't grow memory with every packet. Each tracks at most 65,536 sources, evicting the least recently seen when full.
- **Evasion that follows:** an attacker who sends traffic from more than 65,536 forged sources at once can push a real attacker's state out, resetting that attacker's count. Such a flood also fills the connection table, whose evictions the engine status reports (`connection_evictions`), so the pressure is visible.

### Port scan

**ATT&CK:** T1046 Network Service Discovery. **Severity:** medium.

**Logic:** a source sends connection attempts (SYN without ACK) to many distinct TCP ports on one host within a short window, and most of those attempts don't become established connections.

| Parameter | Value | Why |
|---|---|---|
| Distinct ports | 15 or more, on one destination host | A normal client uses a handful of services on a host and reuses them; scanners probe hundreds of ports per second at default speed |
| Window | 10 s | |
| Established share | at most half | A client really using many services completes its connections; a scan mostly hits closed ports. Full connect scans (`nmap -sT`) complete handshakes only on the few open ports, so they still qualify |
| Repeat | at most every 10 s while the scan continues | |

**Evidence:** number of distinct ports, window, share of established attempts, up to 10 example ports.

**False-positive sources:** vulnerability scanners and monitoring tools that check many ports by design. Allowlist them rather than raising the threshold.

**Known evasions:**
- **Slow scans** below 15 ports per 10 s (`nmap --scan-delay`, `-T1`, `-T2`). This is a documented and tested miss.
- **Distributed scans:** a scan split across many source addresses.
- **UDP scans:** not covered.
- **Decoys** (`nmap -D`): forged scans are detected as scans "from" the decoy addresses. That's correct for detection, but it's why scan detections are never grounds for blocking.

**Tests:** `TestPortScan` in `backend/tests/test_detection/test_behaviour.py` checks:
- at the threshold
- one port below
- repeated ports
- ports spread past the window
- mostly established connections
- repeats while scanning, and a second scan soon after the first

Lab scenarios: `port_scan_fast`, `service_scan`, `port_scan_slow` (expected miss), and held-out `port_scan_connect`, `port_scan_range`, `port_scan_slow_20`.

### Host sweep

**ATT&CK:** T1018 Remote System Discovery. **Severity:** medium.

**Logic:** a source probes many distinct hosts in the same /24 network within a short window. Probes are ICMP echo requests, TCP SYNs and ARP requests. ARP matters because a machine resolves a local address over ARP before sending it any IP packet, so a sweep of the local network is visible almost only as ARP.

| Parameter | Value | Why |
|---|---|---|
| Distinct hosts | 10 or more, in one /24 | An administrator checks a few known hosts; discovery tools walk whole ranges. Grouping per /24 keeps web browsing, which reaches many servers across the internet, from looking like a sweep |
| Window | 10 s | |
| Repeat | at most every 10 s while the sweep continues | |

**Not counted:** echo replies and ARP replies (answers, not probes); ARP probes with sender `0.0.0.0` (a host checking its own address is free); gratuitous ARP (a host announcing itself).

**Evidence:** number of distinct hosts, the /24 network, window, up to 10 example hosts.

**False-positive sources:** monitoring systems that ping every host regularly. Allowlist them.

**Known evasions:**
- **Slow sweeps** below 10 hosts per 10 s.
- **Thin sweeps:** sweeps spread thinly across many networks.

Like scans, sweeps rest on spoofable packets and are never grounds for blocking.

**Tests:** `TestHostSweep` in `test_behaviour.py` checks:
- at the threshold
- nine hosts
- an administrator pinging a few hosts repeatedly
- hosts across networks
- TCP SYN probes
- echo replies

ARP handling is tested in `test_packet_decoder.py`, `test_replay.py` and `test_detector_behaviour.py`. Lab scenarios: `host_sweep_icmp`, `host_sweep_arp` (ARP only, built to evade an IP-based IDS), held-out `host_sweep_tcp`.

### Brute force

**ATT&CK:** T1110.001 Password Guessing. **Severity:** high.

**Logic:** a source makes many login attempts to the same login port on the same host within a minute.
- **Each completed connection** counts as one attempt, on every login port.
- **On SSH, each failed login after the first on a connection** adds one more. The first is the attempt the connection already counts. SSH allows several passwords per connection, and it's encrypted, so failures are inferred from packet sizes (below).
- **No spoofing:** only completed connections are followed, so a spoofed source can't trigger it.

| Parameter | Value | Why |
|---|---|---|
| Login attempts | 10 or more, to one login port on one host | A person logs in a few times an hour; guessing tools try a password every few seconds, usually with several threads |
| Login ports | 21 (FTP), 22 (SSH), 23 (Telnet), 3389 (RDP) | |
| Window | 60 s | |
| Repeat | at most every 60 s while the guessing continues | |

**Failed SSH logins** (`app/detection/ssh.py`): the key exchange ends with a NEWKEYS message, still in cleartext. After it, the server answers every failed login with the same message, the list of login methods still allowed, so on one connection every failure reply has the same size. The detector looks for a run of same-sized server packets starting at the server's second or third packet after NEWKEYS. Each repeat in that run that answers a client packet counts as one failure. The first packet of a different size ends the count for that connection: a successful login, or the server disconnecting. The reasoning is in [DETECTION-HISTORY.md](DETECTION-HISTORY.md#brute-force-password-attempts-inside-ssh-connections-planned-2026-12-15).

**Evidence:** attempts, connections, service, window.

**False-positive sources:**
- **Automation** that opens many SSH connections quickly, such as configuration management tools. Allowlist them.
- **Rejected SSH keys:** a client that offers several keys the server rejects gets one failure reply per key. The SSH server counts those against its own limit (`MaxAuthTries`) too.

**Known evasions:**
- **Slow guessing** below 10 attempts a minute.
- **Distributed guessing:** spread across many source addresses.
- **Hidden SSH failures:** the count rests on packet sizes. A server that sends extra messages before its failure replies, or a client that merges messages into one TCP segment, can hide failures. That gives a miss, not a false alarm.
- **Web login forms:** they run on web ports, where many connections are normal. This needs content inspection.

**Tests:**
- `TestBruteForce` in `test_behaviour.py`: at the threshold, nine connections, spaced-out logins, and attempts without a handshake, which never count.
- `TestBruteForceOverSsh` in `test_behaviour.py`: several passwords per connection adding up, successful logins counting once, and failures inferred only on port 22.
- `test_ssh.py`: the failure count on packet sizes from the development recording, including a successful login, a mistyped password, a session after login, and retransmitted replies.

Lab scenarios: `ftp_bruteforce` and `ssh_bruteforce` (detected), `web_login_bruteforce` (expected miss), held-out variants with 2 and 8 threads (detected), and the held-out SSH set: one thread, a password spray and the OpenSSH client (detected), and slow guessing (expected miss).

## Content rules

Content rules match patterns in a single packet. The four web-attack rules see only HTTP requests, decoded first; the others match packet payloads directly. Patterns, ports and scopes are in `backend/app/signatures/default.json`.

### Web attack rules

**Rules and ATT&CK:** SQL Injection Attempt, XSS Attempt Detection and Directory Traversal Attempt (T1190); Shell Command Injection (T1190, T1059.004).

**Logic:**
1. **Requests only:** a packet is checked only if its payload starts an HTTP request (`GET`, `POST`, `PUT`, `DELETE`, `HEAD`, `OPTIONS` or `PATCH`) and it's sent to port 80, 443 or 8080. Server responses are never checked.
2. **Decoded first:** the request is URL-decoded twice (catching double encoding), `+` becomes a space, and SQL comments (`/*…*/`, on one line) become spaces, because tools use them in place of spaces. Matching ignores letter case. The raw text is never matched, so one payload can't match twice.
3. **Attack structure, not keywords:**

   | Rule | Matches |
   |---|---|
   | SQL injection | Quote-broken tautologies (`' OR 'a'='a`), `UNION SELECT`, stacked queries, a quote followed by a comment, time-based functions (`SLEEP`, `BENCHMARK`, `WAITFOR DELAY`), boolean conditions, subqueries in conditions, `CASE WHEN`, numeric `BETWEEN`, `ORDER BY` probing, error-based functions (`EXTRACTVALUE`, `UPDATEXML`), and quote-and-bracket closes |
   | XSS | `<script`, an event handler inside a tag (after a space or a slash, as in `<svg/onload=`), `javascript:` |
   | Directory traversal | `../` or `..\`, `/etc/passwd`, `/etc/shadow`, `win.ini` |
   | Command injection | A separator (`;`, `\|`, `&`, newline, backtick, `$(`) followed by a shell command (`cat`, `id`, `whoami`, `curl`, `nc`, `bash`, …), but not when the command name is followed by `=` (a parameter name such as `?a=1&id=5`); `${IFS}`; `/dev/tcp/` |

**False-positive sources:** searches and form input with SQL-like words. The lab's normal traffic sends menu searches such as "select from the menu", "delete from my order" and "drop my table reservation". The held-out recordings add others ("order by price", "between 2 and 4 people", "o'reilly's pub"). None raises an alert, because none has an attack's structure.

**Known evasions:**
- **One packet at a time:** a request split across TCP segments, or a POST body sent in its own packet, is only checked for the part in the request packet. This is why most login-form SQL injection requests go unseen; fixing it needs stream reassembly.
- **HTTPS:** encrypted traffic is invisible to payload rules.
- **Encodings not decoded:** `%u` Unicode escapes, overlong UTF-8, HTML entities.
- **SQL structures not covered**, found only in held-out data and deliberately not added: `'/*`, `||` comparisons, `HAVING`, `ASCII(SUBSTRING(…))`.

**Tests:**
- `backend/tests/test_services/test_web_rules.py`: attacks, evasions and look-alike searches for each rule.
- `test_http_request.py`: request detection and decoding, including the one-line comment rule.

Lab scenarios: `sql_injection`, `xss`, `directory_traversal`, `command_injection`, and three held-out sets (web variants, `sqlmap` techniques, hand-written injections).

### Nmap Service Detection

**ATT&CK:** T1046. **Severity:** medium.

**Logic:** a packet contains strings Nmap's service and version probes send, such as `Nmap`, `SF:`, `OPTIONS * HTTP` and `HELP\r\n`.

**False-positive sources:** any traffic that happens to contain those strings, such as legitimate `OPTIONS *` requests.

**Known evasions:** scanners other than Nmap; Nmap without version detection (`-sV`).

**Tests:** `backend/tests/test_services/test_other_content_rules.py`: Nmap probes, and ordinary requests including other `OPTIONS` requests. Lab scenario: `service_scan`.

### Reverse Shell Detection

**ATT&CK:** T1059.004. **Severity:** critical.

**Logic:** a packet contains shell paths or reverse-shell idioms: `/bin/bash`, `/bin/sh`, `nc -e`, `python -c …socket`, `perl -e …socket`.

**False-positive sources:** legitimate traffic carrying these strings, such as scripts or documentation over plain HTTP, or an administrator's commands over an unencrypted protocol.

**Known evasions:** encrypted channels, other shells and languages, and encoded commands.

**Tests:** `test_other_content_rules.py`: `nc -e`, Python and Perl socket shells, `/bin/bash`, and ordinary traffic. No lab scenario sets up a reverse shell; the command-injection scenarios include a `bash -i >& /dev/tcp/` payload, which the command-injection rule catches.

### Opt-in policy checks

`Telnet Access Attempt`, `RDP Connection Attempt`, `SMB Connection Attempt`, `FTP Login Attempt`, `HTTP Basic Auth Detection` and `DNS Zone Transfer` are switched off by default.

- **Use, not attack:** the first five report that a protocol or authentication method is in use. That can matter for a policy (for example "no cleartext logins"), but it isn't an attack. Scans that touch these ports are reported by the port scan detector, and FTP password guessing by the brute-force detector.
- **DNS Zone Transfer:** this rule only checks for TCP port 53, which normal DNS also uses, so it can't tell a zone transfer from a large DNS reply.

They declare no ATT&CK technique. Switched on, they alert on every matching packet: on the original rules, `FTP Login Attempt` alone matched about 250 packets per recording.

### Replaced per-packet rules

`ICMP Ping Sweep`, `TCP SYN Scan Detection` and `SSH Brute Force Attempt` are switched off and kept so their history stays visible. Each judged one packet on its own: every ping, every SYN, every packet to port 22. On the lab recordings, the ping rule alone raised 156 false alerts. The host sweep, port scan and brute-force detectors replace them.
