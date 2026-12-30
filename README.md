# SentryWatch

[![CI](https://github.com/Nana-K-Yentumey/SentryWatch/actions/workflows/ci.yml/badge.svg)](https://github.com/Nana-K-Yentumey/SentryWatch/actions/workflows/ci.yml)

SentryWatch is a network intrusion detection system (Python, FastAPI, Scapy, React), rebuilt around behaviour-based detection and measured on every change.

**[Open the live demo](https://nana-k-yentumey.github.io/SentryWatch/)**: the dashboard in your browser, with real alerts from the attack lab. Nothing to install, no login.

- **What it detects:** port scans, host sweeps (including ARP-only sweeps), password guessing and web attacks.
- **What each alert carries:** the MITRE ATT&CK technique it represents and the evidence behind it, such as how many ports were touched in how many seconds.
- **Automatic blocking:** it can block attackers, but only on evidence a spoofed address can't produce, so forged traffic can't turn it against innocent hosts.
- **Measurement:** a Docker attack lab with real tools (`nmap`, `hydra`, `sqlmap`) measures all of this, and CI fails if detection gets worse.

## Results

On the six lab recordings: 34 attacks with scripted normal traffic around them, scored the same way for every column.

| | Original rules | Current engine | Suricata 8 with ET Open |
|---|---|---|---|
| Attacks detected (of 34) | 26 | **30** | 24\* |
| False-positive alerts | 319 | **2** | 123 |
| Alerts that point at a real attack | 6% | **94%** | 33% |

\* Suricata's figure counts any alert raised against the attacker during an attack, because most ET Open rules name no ATT&CK technique (6 of 34 under the strict score the other columns use). Suricata ran untuned, and SentryWatch was built in this lab, which favours it.

- **The original rules** are the ones SentryWatch started from. Replayed, they reproduce the first measurement exactly. They alert on every ping and every packet to an SSH or FTP port, which is why they seem to "detect" so much while 319 of their 341 alerts are false.
- **The current engine** replaces those rules with behaviour detectors that track per-source activity over time, and web rules that decode requests and match attack structure.
- **The two remaining false positives** are decoy scans forged to come from innocent hosts. The scan detector reports them; automatic blocking refuses to act on them.
- **SSH password guessing** is detected even though SSH is encrypted and allows several passwords per connection: failed logins are inferred from packet sizes. That catches single-threaded guessing and the OpenSSH client, which Suricata misses.
- **Where Suricata wins:** it catches slow scans, which SentryWatch misses, and it's about 2.5 times faster.

Method, metrics and limitations: [docs/EVALUATION.md](docs/EVALUATION.md). The comparison in full: [docs/COMPARISON.md](docs/COMPARISON.md). The dashboard's **Evaluation** page shows the same results.

## How It Works

```mermaid
flowchart LR
    capture[Live capture<br/>or recording] --> core
    subgraph core[Detection core]
        behaviour[Behaviour detectors<br/>scans, sweeps,<br/>password guessing]
        content[Content rules<br/>decoded web requests]
    end
    core --> alerts[Alerts with<br/>ATT&CK ID and evidence]
    alerts --> dashboard[Dashboard and<br/>JSON alert log]
    alerts --> policy{Spoof-proof<br/>evidence?} -->|yes| block[UFW block<br/>with expiry]
```

- **Same code live and offline:** detection runs on packet timestamps, so replaying a recording gives exactly the results live capture would.
- **Testable core:** the detection core has no I/O, so it's fast to test, and it's the part type-checked strictly with mypy.
- **Capped state:** connection state is size-limited and counts evictions, so faked connections can't exhaust memory.

Design decisions and their reasons: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Try It with Docker

The [live demo](https://nana-k-yentumey.github.io/SentryWatch/) shows the dashboard with no backend behind it. This runs the real thing: the dashboard and API, filled with alerts from the six committed lab recordings. It runs on Windows, macOS or Linux, and needs only Docker; no Python or Node.

```bash
git clone https://github.com/Nana-K-Yentumey/SentryWatch.git
cd SentryWatch
docker compose -f compose.demo.yml up --build
```

Open `http://localhost:8080` and log in as `admin`. The password is printed once, the first time the demo starts:

```bash
docker compose -f compose.demo.yml logs backend | grep -A2 "shown only now"
```

Missed it, or recreated the containers? Set a new one with `docker compose -f compose.demo.yml exec backend python -m app.cli set-password admin`.

What the demo does:

- **Loads the recordings:** the six lab recordings go into a new database at first start (31 alerts), each alert dated when its traffic was recorded.
- **Shows the measured results:** the **Evaluation** page compares the original rules with the current engine on those recordings.
- **Nothing live:** it captures no live traffic and never blocks anything.
- **Locked down:**
  - Only the dashboard is published, and only on this machine (`127.0.0.1:8080`). nginx forwards its API calls to the backend, which has no port of its own.
  - Both containers run as ordinary users, with every Linux capability dropped.
  - A random secret key is generated on first start and kept on the data volume.
- **Start again:** `docker compose -f compose.demo.yml down -v` removes the data volume.

CI builds both images and runs this demo on every change.


## Run It Live

- **Linux sensor in Docker:** `compose.sensor.yml` watches a Linux host's network interface as an ordinary user holding only `CAP_NET_RAW`, alert-only. See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).
- **Manual install, including automatic blocking with UFW:** see [docs/SETUP.md](docs/SETUP.md).

## Documentation

| Document | What it covers |
|---|---|
| [ARCHITECTURE.md](docs/ARCHITECTURE.md) | How a packet becomes an alert, and the design decisions |
| [DETECTIONS.md](docs/DETECTIONS.md) | Each detection: logic, ATT&CK technique, parameters, false-positive sources, evasions, tests |
| [DETECTION-HISTORY.md](docs/DETECTION-HISTORY.md) | How each detection was planned, changed and scored, in order |
| [EVALUATION.md](docs/EVALUATION.md) | Method, dataset, metrics, results and limitations |
| [COMPARISON.md](docs/COMPARISON.md) | SentryWatch and Suricata on the same recordings |
| [RESPONSE.md](docs/RESPONSE.md) | Automatic blocking: its rules and how it could be abused |
| [DEPLOYMENT.md](docs/DEPLOYMENT.md) | The Docker demo and the Linux sensor, and their privileges |
| [SETUP.md](docs/SETUP.md) | Installing and running SentryWatch by hand |
| [USAGE.md](docs/USAGE.md) | Dashboard pages, the REST API, the alert log, replaying captures |
| [DEVELOPMENT.md](docs/DEVELOPMENT.md) | Project structure, tests and CI checks |
| [lab/README.md](lab/README.md) | The attack lab: scenarios, normal traffic, recordings |
| [LOG.md](docs/LOG.md) | What was done, in order, including what went wrong |
| [SECURITY.md](SECURITY.md) | How to report a vulnerability, and what counts as one |

## Project History

- **v1** was built as a team project with [Cyberkid-30](https://github.com/Cyberkid-30), and its commit history is preserved in this repository.
- **v2** is my rework: behaviour-based detection, a reproducible attack lab, measured results, safe automatic blocking, a comparison with Suricata, Docker packaging and CI. [LOG.md](docs/LOG.md) records it step by step.
