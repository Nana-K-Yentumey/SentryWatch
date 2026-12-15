# Engineering Log

One dated entry per decision or discovery. Newest at the bottom.

## 2026-12-12 — Setup and baseline

- **Environment:** Windows 11, Python 3.13.7, Node 24.22, git 2.50. Docker and the GitHub CLI are not installed yet.
- **Dependencies:** checked `httpx2`, `httpcore2`, `pwdlib` and `annotated-doc` on PyPI before installing, because typo-squatted package names are a known supply-chain risk. All four are real; `httpx2` and `httpcore2` come from the Pydantic team. Installed cleanly into `backend/venv`.
- **Test baseline:** `pytest` gives 192 passed, 3 failed. All 3 are in `TestMatchTCPFlags`. Commit `09bc637` changed flag matching to require an exact match, but the tests and the docstring still describe "these flags must be present". Left as-is for now: the current detection behaviour will be measured unchanged before it is redesigned, and the redesign replaces the flag-based scan rule.
- **Offline replay works on Windows:** Scapy 2.7.0 wrote a test pcap and streamed it back with `PcapReader`, keeping each packet's original timestamp. Replaying recorded traffic, and timing detections by packet timestamps rather than the system clock, therefore needs no Linux. This machine also has a packet-capture driver installed (`conf.use_pcap` is True), which isn't required for reading files.
- **Docs found out of date:** the README cloned a different repository (`Cyberkid-30/IDS-project`) and `cd backend` didn't account for the repository folder. Fixed. The README also says `/auth/register` needs no login, but the code requires one (left for a separate change).
- **Deferred:** checking the exact Suricata `docker run` command waits for Docker, which isn't installed yet.

## 2026-12-12 — Detection core and offline replay

- **Silent packet loss:** when the capture queue was full, packets were discarded without a count or a log line, even though the method's docstring promised a warning. Each drop is now counted, logged once per burst, and shown in `/system/status` and on the System page. A dropped packet is traffic the IDS never inspected, so the operator needs to know.
- **One decoder for capture and replay:** packet decoding moved out of `PacketSniffer` into `services/packet_decoder.py`, so packets from a pcap file and from a live interface reach detection in exactly the same form.
- **Duplicate rule parsing:** the code that turns rule JSON into `Signature` objects existed twice (the loader script and the database seed). Both now use `services/signature_files.py`; a fresh database still seeds the same 16 rules (15 enabled).
- **Detection core:** `app/detection/` turns parsed packets into `Detection` records with no database, threads or firewall calls. `ContentRuleDetector` wraps the existing matcher unchanged, and a test checks it returns exactly what the matcher returns. The live engine still calls the matcher directly for now.
- **Replay:** `python -m app.cli replay CAPTURE` streams a pcap through the rules and writes JSON Lines. Detections carry the packet's capture time, not the replay time. Replay deliberately skips two live-capture filters: this machine's own addresses and the block list describe the sensor, not the recorded network.
- **Logs moved to stderr:** importing the app printed a log line to stdout, which would have corrupted the replay output. Console logs now go to stderr, with a regression test that runs a fresh interpreter.
- **Every commit tested on its own:** ran the suite at each commit with `git rebase --exec`; all pass apart from the 3 known flag-matching failures.
- **Noted, not changed:** the database seed creates a default `admin` / `admin123` account on first start.

## 2026-12-12 — Attack lab and baseline measurement

- **Lab:** an internal Docker network (no route out) with an attacker, a victim (SSH, FTP, a deliberately non-vulnerable web app), an office client, a spare host and a sensor. The sensor captures on the lab bridge, like a switch mirror port. Checked first that a container can capture on the bridge under Docker Desktop on Windows, and that lab-clock attack times line up with packet timestamps (within ~2 ms).
- **Sensor permissions:** with all capabilities dropped, `tcpdump` created an empty file and exited. It needs `SETUID`/`SETGID` to switch user at start-up, and can't hand files in the mounted folder to its own user, so it runs with `-Z root` inside a container that has only four capabilities.
- **Hydra looped forever:** the web app answered failed logins with HTTP 401, which Hydra's form attack retries instead of counting as a wrong password. It sent ~29,500 requests in 14 minutes. Real login forms answer a wrong password with a normal page, so the app now does too; Hydra then finishes in 2 s with exactly 40 requests.
- **Timeouts on Windows:** the runner's host-side timeout never fired, because stopping the `docker compose` client on Windows doesn't stop the process it starts. Every attack now runs under `timeout` inside the container.
- **Normal traffic built to cause false alarms:** menu searches containing SQL words, HTTP Basic auth, TCP port checks, pings and SSH/FTP logins.
- **Scoring:** detections are folded into alerts exactly as `AlertManager` does (same rule, source and destination within 60 s), then scored per alert. An alert is a true positive only if it comes from the attack's source, during the attack, from a rule mapped to the attack's ATT&CK technique.
- **Baseline (current per-packet rules):** 8 of 12 attacks detected; 11 of 94 alerts point at a real attack (12% precision). The ping rule alone raised 65 alerts, 60 of them false. URL-encoded XSS and command-injection payloads were missed entirely, and the SQL injection rule never fired on `sqlmap`; that episode only counts as detected because one payload tripped the directory-traversal rule. Full report: `docs/evaluation/baseline.md`.
- **Checked by hand:** the fast scan's 0.3 s really covered all 1,000 ports, and `sqlmap` sent 45 requests before correctly deciding the parameter isn't injectable.

## 2026-12-12 — Behaviour detectors

- **Thresholds set before building:** the design, thresholds and known blind spots of the port scan, host sweep and brute-force detectors were committed (`docs/DETECTIONS.md`) before any detector code existed. A held-out recording of attack variants was made at the same point and kept unscored, to check the thresholds weren't fitted to one recording.
- **Connection tracking:** a size-capped table follows TCP handshakes. Only a SYN creates state, so stray packets can't fill it, and evictions are counted. "Established" matters because a spoofed source can't complete a handshake, which makes those detections safe grounds for blocking later.
- **First results:** false positives fell from 83 to 19 on the development recording, and the behaviour detectors themselves raised none on either recording. Recall dropped, and every miss traced to a mechanism, not a threshold:
  - **Local host sweeps are ARP:** `nmap` pinged 254 addresses, but only 4 IP packets reached the wire. On the local network each address has to be resolved over ARP first, and empty addresses never answer.
  - **SSH guessing below threshold:** Hydra tried several passwords per connection, giving 9 connections in 51 s against a threshold of 10. This was a documented blind spot; the threshold was not lowered to fit the number.
- **Held-out check found a real bug:** a second scan starting 15 s after the first fell inside the detector's 300 s silent period and produced nothing. Fixed by firing again at most once per window while an attack continues, so the engine keeps one alert per incident up to date. Both the pre-fix and post-fix scores are kept, and the change is recorded in `DETECTIONS.md`.
- **Test gotcha:** a test's "second scan" reused the first scan's source port, so connection tracking rightly saw retransmissions, not new attempts. A real new `nmap` run uses a new source port.

## 2026-12-13 — ARP sweep detection

- **Why:** local host sweeps were missed because the operating system resolves each local address over ARP before sending any IP packet, and addresses with no host never answer. The design change was written down before any code (`DETECTIONS.md`, change 2).
- **Decoding:** `decode_packet` now turns ARP packets into packets with the sender's address, the address asked about, and the ARP operation. In the development recording, 1,372 of 9,017 packets are ARP.
- **Content rules stay on IP:** the matcher ignores ARP, because a rule with protocol `any` would otherwise match every ARP packet. v1's scores on the baseline recording are unchanged.
- **Which requests count:** requests only, leaving out ARP probes (sender `0.0.0.0`) and gratuitous ARP (a host asking for its own address).
- **Result:** all three lab sweeps are detected, including the ARP-only one built to evade an IP-based IDS, with no new false positives. v2 detects 7 of 12 development attacks and 4 of 6 held-out attacks (held-out data already seen).
- **Gotchas:**
  - A test's tenth "target" was the attacker's own address, which is gratuitous ARP and rightly ignored.
  - Rebase-merging gives commits new IDs, so a document had referenced a commit that no longer exists on `main`. References in documents should use IDs from `main`.
- **For live capture:** the default capture filter `ip` drops ARP before the engine sees it, so it has to include ARP when the behaviour detectors go live.

## 2026-12-13 — Behaviour detectors in the live engine

- **Migrations at start-up:** the app created tables with `create_all`, which never alters existing tables, so schema changes couldn't reach existing databases. Start-up now runs `alembic upgrade head`. First checked that the existing migration builds exactly the same schema as the models, so a database made by `create_all` can be marked at that revision and upgraded.
- **Detector rows:** the three behaviour detectors are stored as rules of kind `behaviour`, so they can be listed and switched on or off. Their logic stays in code, and the API refuses any other change. The matcher loads only `content` rules: a behaviour row has no pattern or ports, so the matcher would treat it as a rule matching every packet.
- **Commit order:** the per-packet rules were switched off only after the detectors ran live, in a separate migration. The pull request is never in a state where live capture has no scan, sweep or brute-force detection.
- **Local packets:** the engine used to drop every packet sent by its own machine before inspecting it. On an attacked server that includes the server's half of every handshake, so brute force could never be detected. The connection tracker now sees all packets; the machine's own traffic still never raises an alert.
- **JSON Lines alert log:** `data/alerts.jsonl`, with field names modelled on Suricata's `eve.json`. One line per new alert; write failures are counted, not raised.
- **Test isolation:** the API test client was running app start-up against the real `data/ids.db`, and engine tests were writing to the real alert log. Both now use temporary locations.
- **End-to-end check:** replaying the baseline recording through the live engine, as if it ran on the victim, gave exactly v2's behaviour alerts (port scan, host sweep, FTP brute force), **but only with automatic blocking off.** With the default settings, a benign menu search tripped the "critical" SQL rule and the benign host was blocked. An early nmap probe tripped the command-injection rule and the attacker was blocked, and because the engine ignores packets from blocked addresses, it missed the sweep and brute force that followed. Recorded for the safe-blocking work.

## 2026-12-13 — Automatic blocking off by default

- `AUTO_BLOCK_CRITICAL` now defaults to `false`. The live-engine replay showed that blocking on a single critical match blocked the benign host (SQL-word false positive) and the attacker early (command-injection false positive on an `nmap` probe). The block then hid the rest of the attack, because blocked sources aren't inspected.
- Blocking can still be switched on. Making it safe is separate work: block only on evidence a spoofed source can't produce (established connections), keep an allowlist, make blocks expire, and keep inspecting blocked sources instead of going blind to them.

## 2026-12-13 — TCP flag matching

- **The 3 failing tests, explained:** commit `09bc637` changed flag matching from "the rule's flags are present" to "the flags are exactly equal", but left the tests and the docstring describing the old behaviour.
- **Neither behaviour was right:**
  - *"Present"* made a SYN rule fire on every SYN-ACK reply, so servers answering connections looked like scanners.
  - *"Exactly equal" as a string* made an empty setting match nothing, and let an ECN-capable SYN (`SEC`) slip past a SYN rule.
- **New rule:** flags match exactly as a set, ignoring the ECN flags E and C. An empty setting matches anything, and a trailing `+` (as in Suricata) means "at least these flags". The API now rejects settings that can't match, such as `SYN` or a lowercase `s`.
- **Result:** the full test suite passes on this branch for the first time since the repository was cloned.

## 2026-12-13 — Dashboard for behaviour detection

- **Signatures page:** behaviour detectors are marked as built-in. The Match column states their thresholds in plain words ("10+ connections in 60 s, ports 21, 22, 23, 3389"), and Details opens a read-only view with the parameters and an ATT&CK link. Edit and Delete aren't offered for detectors; the on/off switch works as for any rule.
- **Alert page:** shows whether a per-packet rule or a behaviour detector raised the alert, links ATT&CK techniques, and shows a behaviour alert's evidence. The payload panel is hidden for behaviour alerts, because it held only the last packet of the pattern ("[No payload]" for an ARP sweep), which explains nothing.
- **System page:** connections tracked, connections evicted because the table was full, and alert log write failures, next to the queue-full drop count.
- **How it was checked:** there is no frontend test framework. Each commit was linted and built, and the pages were checked in a browser against a backend serving alerts from the baseline recording replayed through the live engine.
- **Gotcha:** environment variables set inline through `cmd /c "set X=... && ..."` didn't reach the server process. The backend silently opened the default `data/ids.db`, so the alert list was empty. A small `.cmd` script that sets the variables works.

## 2026-12-13 — Content rules

- **Checked before writing it down:** issue #10 claimed the web rules match server responses. Counting matches in both recordings showed every one was client traffic to port 8080, because the destination-port limit already excludes responses. The issue was corrected, with a comment.
- **Held-out web recording first:** web attacks using different payloads, encodings and evasions, plus harmless look-alike searches the standard run doesn't use, were recorded and left unscored before any rule changed. The planned changes, with their exact patterns, were committed next. One limitation is stated in the plan: the same person wrote the held-out attacks and the patterns.
- **One change during the build, before scoring:** the planned command-injection pattern would have matched `?a=1&id=5`, an ordinary query string with a parameter named like a Unix command. A command name followed by `=` no longer counts.
- **Built:**
  - Web rules check only HTTP requests, URL-decoded twice, with SQL comments treated as spaces.
  - Their patterns match attack structure instead of keywords.
  - The port-only rules are opt-in policy checks.
  - Every rule declares its ATT&CK techniques. The evaluation now uses them, replacing its separate table, and dashboard and log alerts carry them.
  - Migrations update existing databases, but only built-in rules still at their original default pattern.
- **Results:** zero false positives on all three recordings. Attacks detected: 9 of 12, 4 of 6, and 5 of 5 held-out web. Every hand-written held-out web request (15 of 15) was caught by the right rule.
- **The finding the headline hides:** per request, the rules matched only 43 of about 163 tampered `sqlmap` requests. The episode counts as detected only because the tool sends so many. The patterns were not tuned against those held-out requests; improving them needs a fresh held-out recording.
- **Process slip:** I committed once with a failing test, because my command chain didn't stop when a test failed. I fixed it before pushing and switched to a commit helper that refuses to commit unless every test passes.

## 2026-12-14 — SQL injection, second revision

- **Measure first:** evaluation reports now show requests caught per attack, so "attack detected" can no longer hide that most of an attack's requests went unrecognised.
- **Fresh held-out recording before any design:** `sqlmap` error- and time-based tests, random case with full character encoding, the login form's POST body, hand-written payloads in new structures, and new SQL-like harmless searches.
- **Designed only from already-scored data:** seven pattern parts, covering subqueries in conditions, `CASE WHEN`, numeric `BETWEEN`, `ORDER BY` probing, error-based functions and quote-bracket closes. Structures known only from the held-out set were deliberately left out.
- **Result on the unseen recording:** `sqlmap` requests caught rose from about 40% to 97–99%, with no false positives.
- **Still missed:**
  - **Login-form POST bodies:** `sqlmap` sent every body in a separate packet from its headers, and each packet is checked on its own, so they were never seen. Fixing that needs stream reassembly.
  - **Four held-out-only hand-written structures**, as intended.
- **Found along the way:**
  - **Decoder bug:** SQL-comment stripping could pair a `/*` in the query with the `*/` of an `Accept: */*` header and swallow the text in between. It's now limited to one line; re-scoring confirmed no result depended on it.
  - **XSS gap:** the rule missed `<svg/onload=…>`, where a slash separates the tag name from the handler. Fixed from development data.
- **Caught before committing:** one figure in the summary table was wrong ("23 of 45" instead of 14 of 45). Every figure was then checked against its report.

## 2026-12-14 — Safe automatic blocking

- **Rules first:** the blocking rules, settings and an abuse-and-defence table were committed in `docs/RESPONSE.md` before any code. A block needs all of these:
  - evidence a spoofed address can't produce (an established TCP connection)
  - severity of at least high
  - a source that isn't protected
  - room under a per-minute limit
- **Two old faults fixed first:**
  - **Rule order:** UFW rules were appended, so an earlier `allow` could override them. They're now inserted first.
  - **Blind spot:** the engine stopped inspecting blocked sources, so a block hid the rest of an attack. Blocked sources are now inspected and alerted on.
- **Built:**
  - **Engine:** a response policy decides on every detection the engine alerts on, and every decision and its reason is counted.
  - **Blocks:** a block is recorded only if UFW applied it. Automatic blocks expire after an hour, and their UFW rules are removed.
  - **Firewall page:** shows when each block expires.
- **Checked in the lab:** a new recording with an `nmap` decoy scan forged from the office client and the spare host. Evaluation now simulates the policy over a recording. Across all five recordings, no host other than the attacker would be blocked, even with the minimum severity lowered to low so the anti-spoofing rule is tested on its own. Under the old rule, the development recording blocked the office client.
- **Honest limits:**
  - **Simulation only:** the lab results simulate decisions and never run UFW. UFW handling and expiry are covered by unit tests.
  - **Shared addresses:** blocking an address many people share, such as a NAT gateway, still blocks them all.
- **Slip, caught:** I stashed work to compare a test failure against `main`, and restoring it clashed with a `data/` folder my own test run had created in the repo root. I checked every restored file against the stash before dropping it; nothing was lost. The failure itself was already on `main`: one migration test assumes it runs from `backend/`.

## 2026-12-14 — Comparison with Suricata

- **Method first:** before scoring, `docs/COMPARISON.md` fixed:
  - **Setup:** Suricata 8.0.8, ET Open as shipped, `HOME_NET` set to the victim.
  - **Scoring:** a strict score (the rule must declare the attack's ATT&CK technique) and an any-alert score, for both tools.
  - **Expectations**, written down before any result.
  - **No mapping:** Suricata's rules weren't mapped to techniques by hand, because that would have me grading the competitor.
- **Two decisions came from one trial run:**
  - **Checksum rules left out:** 5,408 of 5,482 alerts were "invalid checksum", an artifact of recording on a Docker bridge, so those three rules were left out.
  - **Replies count:** some ET rules alert on the server's reply, so the any-alert score counts the attacker on either side.
- **Built:**
  - a runner for Suricata
  - an `eve.json` reader
  - the any-alert score
  - a `compare` command
  - a script that repeats a recording, for speed tests
- **Results across 30 attacks:**
  - **Attacks detected:** SentryWatch 25, Suricata 23 (any alert) or 6 (strict).
  - **False alarms on normal traffic:** SentryWatch 2, Suricata 88.
  - **Speed:** Suricata 2.5 times faster on a 321,350-packet file.
- **Expectations that were wrong:**
  - **Web attacks:** I expected Suricata to win. SentryWatch caught 14 of 14, Suricata 12.
  - **Speed:** I expected a bigger gap. Suricata ran single-threaded in Docker on Windows, far from its best.
- **Finding for later:** about three-quarters of SentryWatch's time goes into parsing packets with Scapy, before any rule runs. That also caps live capture at a few thousand packets a second.
- **Home advantage, stated:** SentryWatch's web rules were revised after the held-out web recordings were scored. On the two recordings neither tool was tuned on, SentryWatch detected 7 of 9 attacks and Suricata 6 of 9.
- **Slips, caught:**
  - **Wrong figures:** three figures in the first draft of the results were wrong. Every figure was then recomputed from the reports.
  - **Stash too wide:** a stash meant to set aside new code also took files under `lab/`. Nothing was lost, and the running Suricata job wasn't affected.

## 2026-12-14 — Insecure defaults removed

These three weaknesses were known from the first audit. They were kept out of the public issue list until fixed, because they were exploitable on any default install.

- **Forgeable logins:** login tokens were signed with a `SECRET_KEY` default that is published in this repository, so anyone could forge a token for any user. The API now refuses to start with that default, or with a key under 32 characters, unless `DEBUG` is on.
- **Any website could call the API:** CORS allowed every origin. Origins now come from `CORS_ORIGINS`, which defaults to the dashboard's dev address, and `*` is refused.
- **Known admin password:** every new database got `admin` / `admin123`, and the password was written to the log. The first admin now gets `ADMIN_PASSWORD`, or a random password printed once and never logged. Older databases that still have `admin123` are refused until `python -m app.cli set-password admin` is run.
- **Checked on the real server,** not only in tests:
  - it refuses the default key
  - the printed password logs in, and `admin123` doesn't
  - the password isn't in the log file
  - another site's request gets no CORS permission
- **Found along the way:**
  - **Hidden queries:** the app's database session doesn't flush automatically, so a query can miss a row added in the same session. The new account code flushes explicitly.
  - **Short passwords:** passwords set through the API need only 6 characters. The login form uses the same check, so raising it would lock out existing short passwords. Left for later.

## 2026-12-14 — CI

- **Detection regression check:** `check-detections` replays every committed recording and fails if an attack the baseline detects is missed, or false alarms rise. Attacks are compared by name, so a new detection can't hide a lost one. Tested by switching off the SQL injection rule: the check named the one attack that stopped being detected.
- **Lint:** ruff, with a chosen rule set: errors, likely bugs, import order and modern syntax. Style rewrites the codebase doesn't follow, such as `Optional[X]` to `X | None`, are switched off rather than applied everywhere. Ruff found four re-raised errors that dropped their cause and ten invalid escape sequences; those fixes are a commit of their own. The formatting is one mechanical commit.
- **Types:** strict mypy on the detection package. It already passed; only two constructors it calls needed a return annotation.
- **Workflow:** three jobs (backend, detection, frontend), actions pinned to commit SHAs, read-only permissions.
- **Not yet:**
  - **Docker smoke test:** the plan's smoke test of the Docker demo waits for the packaging work, because there are no images yet.
  - **Dependency updates:** automated update PRs (Dependabot) were left out for now.

## 2026-12-14 — Recordings in the dashboard

- **Capture time first:** alerts were stamped, and grouped within 60 s, by the clock at the moment the engine handled a packet. Live, that is the capture time; for a replay it would put every alert at the replay time and group packets hours apart. Alerts now use the packet's capture time, which is what the evaluation already assumed.
- **`load-capture`:** feeds a recording to the live engine, so the dashboard shows exactly the alerts live capture would have raised. The engine it uses never blocks, and doesn't drop packets by the replaying machine's own addresses. The development recording loads as 9 alerts, matching its evaluation report. Checked in the dashboard: the alerts appear under 12 December, when the traffic was recorded.
- **Found while checking:** the API sent alert, rule and user times without a timezone, so browsers outside UTC would have shown them shifted by their offset. It went unnoticed because this machine runs on UTC. All response times are now marked as UTC.

## 2026-12-14 — Docker demo

- **Images:**
  - **Backend:** two stages on `python:3.13-slim`, running as uid 10001, with a health check on `/ping`. It generates a secret key on first start, readable only by its owner and kept on the data volume.
  - **Dashboard:** built with Node and served by nginx's unprivileged image, which also forwards `/api` to the backend. The dashboard and API share one address, so CORS never comes into play.
- **Demo:** `compose.demo.yml` loads the five lab recordings once (24 alerts). Only the dashboard is published, on `127.0.0.1:8080`. Both containers drop every capability and can't gain privileges.
- **Checked by hand:**
  - a fresh start loads the recordings
  - a restart keeps the key and data and doesn't load the recordings again
  - the backend port is unreachable from the host
  - logging in through the dashboard works
- **CI:** a new job builds both images, starts the demo, logs in with the printed password, and checks that alerts were loaded. The same steps were run locally first.
- **Found while testing:**
  - **Lost password:** the one-time password lives only in the first container's logs, so recreating the containers loses it. The demo and README now say how to set a new one.
  - **Line endings:** Git on Windows would convert the entrypoint script's line endings, which Linux can't run, so `.gitattributes` keeps shell scripts and Dockerfiles in Unix format.
  - **Slip:** my first check that the key survives a restart didn't actually run. Git Bash rewrote the container path, so the comparison was between two errors. I spotted it in the output and repeated the check properly.

## 2026-12-14 — Linux sensor

- **Fixed first:** capture permission was decided by running `getcap` on the Python binary. That fails in a venv (a symlink), when `getcap` isn't installed, and when a container doesn't grant the capability. Root was also always allowed, though root in a container that drops `CAP_NET_RAW` can't capture. The check now reads the effective capability set from `/proc/self/status`.
- **Sensor image:** the same backend, plus libpcap and `cap_net_raw` on the Python binary, with every setuid bit removed. The container allows only `NET_RAW` and has a read-only root filesystem.
- **Wrong turn, caught:** my first test said `no-new-privileges` didn't block the file capability. That test started Python directly. Through the real entrypoint (shell, then Python) it does block it, so the sensor can't use the flag; removing setuid programs covers what the flag guards against. Recorded with both results in `docs/DEPLOYMENT.md`.
- **Alert-only by design:** UFW refuses to run as anyone but root and manages the host's own configuration, so a non-root container can't drive it.
- **Tested live:** on Docker Desktop's Linux VM, watching the lab bridge. A port scan and a SQL injection from the lab's attacker raised alerts within seconds, captured as uid 10001 with only `CAP_NET_RAW`. CI checks capture on a real Linux runner. A physical host's network card hasn't been tested yet.
- **Found while testing:** nginx couldn't write its generated config to a temporary folder Docker had created owned by root. It's now mounted owned by nginx's user.

## 2026-12-14 — Evaluation page

- **What it compares:** "v1" now means today's content rules alone, which were fixed in Phase 4, so v1 against v2 would no longer show what changed. The page compares the original rule files, from git history, with the current engine.
- **Reproducing the original:** replaying the original rules first gave 0 detections. They declare no ATT&CK techniques, and the table the evaluation used to score them was removed in Phase 4. With that table's techniques added back to the snapshot, the replay reproduces the original development result exactly: 8 of 12 attacks, 83 false positives.
- **Results:** across 30 attacks, the original rules detect 22, with 240 false alarms in 261 alerts; the current engine detects 25, with 2 in 24. The original rules seem to beat the current engine on scans and password guessing only because they fire constantly. The page explains this beside the numbers, so the chart can't mislead.
- **Chart:** false alarms by rule, as horizontal bars. Violet and aqua were chosen because orange and blue already mean severity on this dashboard. The pair was validated against the dark panel (colour-blind separation ΔE 15.1). The chart has a legend, a hover tooltip and a table view.
- **Kept small:** the page loads on demand, so the charting library (378 kB) stays out of the main bundle, which is unchanged at 294 kB.
- **Kept honest:** CI regenerates the results and fails if the committed file differs, so a rule change can't leave the page showing old numbers.
- **Checked in the Docker demo:** the page, the tables, the chart, the tooltip and the table view.

## 2026-12-14 — README and docs

- **README:** down from 675 lines to about 110. It now has a results table (original rules, current engine, Suricata), a diagram, the one-command demo and an index of the docs. The reference material moved unchanged into `SETUP.md`, `USAGE.md` and `DEVELOPMENT.md`. The old project tree was out of date (it predated the detection, response and evaluation packages, and listed a `.env` in the repository), so it was rewritten rather than moved.
- **New:** `ARCHITECTURE.md` (diagrams and the design decisions) and `EVALUATION.md` (method, metrics, dataset, results, known misses, limitations).
- **Checked against the code:** the design notes once planned for byte counts in the connection table; it stores handshake state and timing, so the doc says that. The held-out recordings have all since informed changes, so the docs don't present current results on them as unseen.
- **Checked:** every relative link and anchor across the repository's Markdown resolves. All three diagrams were rendered with Mermaid before committing, and the wide one was redrawn top to bottom so it stays readable on GitHub.

## 2026-12-14 — Detections reference

- **`DETECTIONS.md`:** now a reference, with one section per detection: logic, ATT&CK technique, severity, parameters, evidence, false-positive sources, known evasions and tests. The content rules are covered as fully as the behaviour detectors. The dated plans, changes and results moved unchanged into `DETECTION-HISTORY.md`, because they show each method was written down before its results.
- **Found while writing it:** the Nmap service-detection and reverse-shell rules had no tests at all. A first draft of the reference claimed they did; checking every test reference against the files caught it. Both rules now have tests.

## 2026-12-15 — Blocking tested against real UFW

- **Why:** automatic blocking had only ever been unit-tested and simulated; no real firewall rule had been made. SentryWatch was installed by hand, with UFW enabled, on a copy of the lab's victim (real Linux kernel, real UFW), and attacked from the lab.
- **The first run found three problems:**
  - **Empty firewall:** UFW refuses to insert at position 1 when it has no rules, so blocking never worked on a freshly enabled firewall. The Phase 5 rule-order change caused this, and its unit test only checked the command text.
  - **Own address:** local addresses came from asking which address reaches 8.8.8.8, which finds nothing on a network with no internet route, so the server didn't protect its own address.
  - **Hidden counts:** the status API dropped the blocking decision counts.

  All three were fixed with tests.
- **The rerun passed every check:** the attacker was blocked by a real UFW rule while the office client wasn't; the block expired and was removed; a block went in above an existing `allow 21/tcp` and still stopped the attacker; a decoy scan blocked no one.
- **Lesson:** the safety design held even while the feature was broken. A failed UFW command recorded no block, so the dashboard never claimed protection that didn't exist. But it took a real firewall to find the break.

## 2026-12-15 — SSH password guessing inside a connection (issue #18)

- **Why:** hydra tried 40 SSH passwords over 9 connections in 51 s and wasn't detected, because the brute-force detector counted connections and SSH allows several passwords on each.
- **Method:** planned and committed before the code, from the already-scored development recording only. A held-out SSH recording (one thread, a password spray, the OpenSSH client, slowed-down guessing, plus a mistyped password, a deploy script and longer sessions as normal traffic) was made alongside the plan and kept unscored until the change was built.
- **How it works:** SSH is encrypted after its key exchange, but the server answers every failed login with the same message, so on one connection every failure reply has the same size. The detector now counts login attempts: each connection is one, and each further failed login inferred from those sizes adds one.
- **The held-out check found a flaw:** a connection and the failure reply to its first password were both counted, so one password per connection counted twice. That double count was the only reason one held-out attack was caught. It was fixed, recorded as a change after scoring, and the held-out recording is now labelled seen.
- **It also found a scoring quirk:** attacks in the lab follow each other 15 s apart, inside the detector's 60 s window, so the slow run is credited with the previous attack's alert. Replaying each attack on its own showed it really is missed, and every report says so.
- **Results:** SSH guessing is detected wherever it runs at 10 or more attempts a minute, with no new false alarms. Suricata, on the new recording, caught only the spray.
- **Also fixed:** existing databases kept showing a detector's old description and thresholds; start-up now refreshes them.

## 2026-12-15 — Each attack credited only with its own detections

- **Why:** the SSH work showed the scorer could credit one attack with a detection made of the previous attack's traffic, because lab attacks follow each other within the behaviour detectors' 60 s window.
- **Change:** planned before building. During every replay, each attack's time window also goes through a fresh engine of its own, and an attack counts as detected only if the same rule fires both in the full replay and alone. Alerts and precision are judged as before.
- **Effect:** one attack changed, the slow SSH run, now a miss as its design says. Nothing else moved on any recording, for either engine. Two times to detect grew where an earlier attack had made them look sooner. The current engine detects 30 of 34.
- **Kept fair:** the extra replays are left out of reported throughput. Suricata can't be replayed per attack without one run each, so its scores stay as they were, which can only favour it.
