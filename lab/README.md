# SentryWatch Attack Lab

A small, isolated Docker network for producing **labelled** traffic recordings: real attack tools run against a victim while an office client generates normal traffic, and a sensor records every packet. Each recording comes with the exact start and end time of every attack, so detection can be measured rather than guessed.

## Hosts

| Host | Address | Role |
|---|---|---|
| `attacker` | 172.28.0.10 | Runs the attacks: `nmap`, `hydra`, `sqlmap`, `curl` |
| `victim` | 172.28.0.20 | SSH (22), FTP (21) and a small web app (8080) |
| `benign` | 172.28.0.30 | Normal office traffic for the whole session |
| `spare` | 172.28.0.40 | An idle host, so host sweeps find more than the victim |
| `sensor` | — | Records everything on the lab network with `tcpdump` |

- **Isolated:** the network is `internal`, so it has no route out. Attack tools can only reach lab containers.
- **Sensor placement:** the sensor captures on the lab network's bridge, like a mirror port on a switch, so it sees traffic between *all* hosts. A sensor on the victim alone would miss attacks aimed at other hosts, such as most of a host sweep.
- **Least privilege:** the sensor drops all Linux capabilities and adds back only the four `tcpdump` needs.
- **Not vulnerable:** the web app escapes all input and never runs a query or a command. The lab measures whether attacks are *detected* on the network, not whether they succeed.
- **Lab-only credentials:** the passwords in `compose.yaml` exist only inside this network. The attack wordlist doesn't contain them, so every brute-force attempt fails, as most real ones do.

## Recording

Needs Docker with Compose v2 and Python 3.9+ (standard library only).

```bash
python lab/run_lab.py --output-dir lab/captures/my-run
```

The run takes about 15 minutes. It builds and starts the lab, starts the capture and normal traffic, waits 60 seconds, runs each attack with a 15-second gap, waits another 60 seconds, then stops everything. `--set holdout`, `--set holdout-web`, `--set holdout-sqli` or `--set holdout-ssh` runs held-out variants instead (see below), `--only NAME ...` runs a subset of attacks, and `--keep-running` leaves the lab up afterwards.

| File | Contents |
|---|---|
| `capture.pcap` | Every packet on the lab network |
| `labels.csv` | One row per attack episode: ATT&CK IDs, source, start and end time, exit code, evasion |
| `manifest.json` | Host roles, run timing and tool versions |
| `attack-output.txt` | What each attack tool printed |

Episode times are read from the lab's own clock, the same clock that timestamps the captured packets, so labels and packets line up to within milliseconds.

Only `captures/baseline/`, the `captures/holdout*/` recordings and `captures/spoofing/` are committed; other recordings are ignored by git.

## Attacks

| Scenario | ATT&CK | What it does | Evasion |
|---|---|---|---|
| `port_scan_fast` | T1046 | SYN scan of the 1,000 most common ports | |
| `service_scan` | T1046 | Service and version detection on the open ports | |
| `port_scan_slow` | T1046 | SYN scan of 10 ports, one probe every 6 seconds | Stays under per-second rate thresholds |
| `host_sweep_icmp` | T1018 | ICMP echo sweep of the subnet | |
| `host_sweep_arp` | T1018 | ARP sweep of the subnet | No IP packets for an IP-based IDS to inspect |
| `ssh_bruteforce` | T1110.001 | 40 passwords against SSH, 4 threads | |
| `ftp_bruteforce` | T1110.001 | 40 passwords against FTP, 4 threads | |
| `web_login_bruteforce` | T1110.001 | 40 passwords against the web login form | |
| `sql_injection` | T1190 | `sqlmap` against the search box | |
| `xss` | T1190 | Cross-site scripting payloads, URL-encoded as a browser sends them | |
| `directory_traversal` | T1190 | Path traversal attempts, raw and encoded | |
| `command_injection` | T1190, T1059.004 | Shell injection, including a reverse-shell attempt | |

### Held-out variants (`--set holdout`)

Variants of the standard attacks with different tools, speeds and thread counts. Detection thresholds are developed against the standard recording only; the held-out recording is scored once, afterwards, to check that the thresholds weren't fitted to one recording.

| Scenario | ATT&CK | What it does | Evasion |
|---|---|---|---|
| `port_scan_connect` | T1046 | Full TCP connect scan of the 200 most common ports | |
| `port_scan_range` | T1046 | SYN scan of ports 1–1024 at up to 100 probes per second | |
| `port_scan_slow_20` | T1046 | SYN scan of 20 ports, one probe every 3 seconds | Stays under per-second rate thresholds |
| `host_sweep_tcp` | T1018 | TCP SYN sweep of the subnet on ports 22, 80 and 443 | |
| `ssh_bruteforce_2_threads` | T1110.001 | 25 passwords against SSH, 2 threads | |
| `ftp_bruteforce_8_threads` | T1110.001 | 40 passwords against FTP, 8 threads | |

### Held-out web attacks (`--set holdout-web`)

Web attacks with different payloads, encodings and evasions from the standard set. They were recorded before the content rules were rewritten, to check the new patterns on attacks they weren't written against. In held-out runs, the office client also searches for look-alikes the standard run doesn't use, such as "fish & chips", "union square location" and "1=1 lunch deal".

| Scenario | ATT&CK | What it does | Evasion |
|---|---|---|---|
| `sql_injection_tampered` | T1190 | `sqlmap` with tamper scripts | `/**/` for spaces, `BETWEEN` for comparisons |
| `sql_injection_manual` | T1190 | Tautology, `UNION`, stacked and time-based injection by hand | |
| `xss_variants` | T1190 | Mixed-case tags, event handlers, `javascript:` links | Mixed case, double URL encoding |
| `directory_traversal_variants` | T1190 | `....//`, encoded dots, Windows separators | Double URL encoding, backslashes |
| `command_injection_variants` | T1190, T1059.004 | Newline separator, `$IFS`, backticks, download-and-run | `$IFS` instead of spaces |

### Held-out SQL injection (`--set holdout-sqli`)

Recorded before the SQL injection rule's second revision, to check it on attacks it wasn't written against. The office client adds its own look-alikes, such as "order by price", "between 2 and 4 people" and "o'reilly's pub".

| Scenario | ATT&CK | What it does | Evasion |
|---|---|---|---|
| `sqlmap_error_and_time` | T1190 | `sqlmap` error-based and time-based tests, level 3 | |
| `sqlmap_randomcase_charencode` | T1190 | `sqlmap` boolean and UNION tests | Random keyword case, every character URL-encoded |
| `sqlmap_login_form` | T1190 | `sqlmap` against the login form's POST body | Payload in the request body |
| `sql_injection_manual_2` | T1190 | Hand-written: `') OR ('1'='1`, `ORDER BY`, `HAVING`, `IN (SELECT …)`, `ASCII(SUBSTRING(…))`, stacked `SELECT` | |

### Held-out SSH password guessing (`--set holdout-ssh`)

Recorded before the brute-force detector learned to count password attempts inside SSH connections ([issue #18](https://github.com/Nana-K-Yentumey/SentryWatch/issues/18)), to check it on attacks it wasn't built against. The office client adds SSH use that could look like guessing:
- **A mistyped password:** a failed login followed by a successful one, every 120 s.
- **A deploy script:** three commands over three connections, every 180 s.
- **A longer session:** one that prints a same-sized line six times, every 120 s.

| Scenario | ATT&CK | What it does | Evasion |
|---|---|---|---|
| `ssh_bruteforce_1_thread` | T1110.001 | 40 passwords against SSH, one connection at a time | |
| `ssh_password_spray` | T1110.003 | 3 common passwords against 8 user names | |
| `ssh_guessing_openssh_client` | T1110.001 | 20 passwords with the OpenSSH client instead of hydra, one per connection | |
| `ssh_bruteforce_slow` | T1110.001 | 15 passwords, 7 seconds between attempts | Fewer than 10 attempts a minute |

### Automatic blocking (`--set spoofing`)

Checks the response policy in [docs/RESPONSE.md](../docs/RESPONSE.md). A decoy scan sends identical SYN scans forged to come from the office client and the spare host, so the scan detector reports scans "from" them. Blocking must never pick those addresses: a forged address can't complete a handshake. SQL injection and password guessing over real connections follow, and should get the attacker blocked.

| Scenario | ATT&CK | What it does | Evasion |
|---|---|---|---|
| `decoy_scan` | T1046 | `nmap -D` SYN scan of 200 ports | Forged decoy source addresses |
| `sql_injection_after_decoys` | T1190 | Two SQL injection requests | |
| `ftp_bruteforce_after_decoys` | T1110.001 | 40 passwords against FTP | |

## Normal traffic

`scripts/benign.sh` runs on the `benign` host for the whole session. Part of it deliberately *looks* suspicious, because a false-alarm rate measured on obviously harmless traffic means nothing:

- **Web:** browsing and menu searches every 5 seconds, including searches such as "select from the menu", "delete from my order" and "drop my table reservation".
- **Admin page:** logins with HTTP Basic authentication every 40 seconds.
- **Monitoring:** health checks with TCP port checks on 22 and 8080 every 30 seconds.
- **Admin work:** pings to three hosts and a successful SSH login every 60 seconds.
- **FTP:** a successful FTP listing every 90 seconds.

## Evaluating a recording

From `backend/`, with its virtual environment active:

```bash
python -m app.cli evaluate ../lab/captures/baseline --output ../docs/evaluation/baseline.md
```

This replays the capture through the detection rules, groups detections into alerts as the live engine does, and scores the alerts against the labelled episodes. The report's *Method* section defines each measure.

## Limitations

- **Small and synthetic:** one victim, one attacker, scripted normal traffic. False-alarm counts show *which* rules are noisy and why, not the rate a real network would produce.
- **Cleartext web:** the web app uses plain HTTP so payloads are visible. Over HTTPS, payload rules see nothing.
- **Failed attacks only:** no brute force succeeds and no injection works, so the recordings say nothing about detecting what an attacker does after getting in.
