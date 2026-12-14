# SentryWatch — Network Intrusion Detection System (IDS)

[![CI](https://github.com/Nana-K-Yentumey/SentryWatch/actions/workflows/ci.yml/badge.svg)](https://github.com/Nana-K-Yentumey/SentryWatch/actions/workflows/ci.yml)

A signature-based Network Intrusion Detection System for small-scale business networks, featuring a real-time web dashboard. Built with **Python (FastAPI + Scapy)** on the backend and **React (Vite)** on the frontend.

---

## Project History

- **v1** was built as a team project with [Cyberkid-30](https://github.com/Cyberkid-30), and its commit history is preserved in this repository.
- **v2** (in progress) is my rework of the detection engine: behaviour-based detection, a reproducible attack lab, measured detection results and safer automatic blocking.

---

## Features

### Backend (Python/FastAPI)

- **Packet Capture**: Real-time network traffic capture using Scapy
- **Signature-Based Detection**: Pattern matching against known attack signatures
- **REST API**: Full-featured API for management and monitoring
- **Alert Management**: View, filter, and manage security alerts
- **SQLite Database**: Lightweight, file-based storage
- **Extensible Signatures**: JSON-based signature definitions
- **User Authentication**: JWT-based auth with Argon2 password hashing (register, login, token-protected endpoints)
- **Bounded Packet Queue**: Captured packets are pushed onto a bounded queue and processed in batches by a dedicated writer thread — reduces SQLite lock contention under load
- **UFW Firewall Integration**: Manual block/unblock/list via API, and optional automatic blocking that only acts on evidence a spoofed address can't produce (off by default; see [Auto-Blocking](#auto-blocking))
- **Comprehensive Test Suite**: 174+ unit and integration tests

### Frontend (React/Vite)

- **Live Dashboard**: Real-time detection status, alert stats, severity breakdown, top source IPs, and most triggered signatures
- **Alert Management**: Paginated, filterable alert list with inline status changes and delete confirmation
- **Signature CRUD**: Full create, read, update, delete, and toggle for detection signatures
- **Detection Engine Control**: Start/stop detection, reload signatures, view system config and network info
- **Configurable Backend URL**: Change the API target at runtime via the System page (no rebuild required)
- **Dark-Themed UI**: Modern, responsive design with animated status indicators
- **Smart Polling**: Auto-polls the backend; pauses when the browser tab is hidden

---

## System Requirements

- **Docker demo**: Docker only, on any OS (see [Try It with Docker](#try-it-with-docker))
- **OS**: Ubuntu Linux 20.04 / 22.04 (packet capture tested on Linux)
- **Python**: 3.10+
- **Node.js**: 18+
- **npm**: 9+
- **Root privileges** or `CAP_NET_RAW` capability for packet capture

---

## Try It with Docker

The quickest way to see SentryWatch: the dashboard and API, filled with alerts from the five committed lab recordings. It runs on Windows, macOS or Linux, and needs only Docker; no Python or Node.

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

- **Loads the recordings:** the five lab recordings go into a new database at first start (24 alerts), each alert dated when its traffic was recorded.
- **Shows the measured results:** the **Evaluation** page compares the original rules with the current engine on those recordings.
- **Nothing live:** it captures no live traffic and never blocks anything.
- **Locked down:**
  - Only the dashboard is published, and only on this machine (`127.0.0.1:8080`). nginx forwards its API calls to the backend, which has no port of its own.
  - Both containers run as ordinary users, with every Linux capability dropped.
  - A random secret key is generated on first start and kept on the data volume.
- **Start again:** `docker compose -f compose.demo.yml down -v` removes the data volume.

CI builds both images and runs this demo on every change.

**Live capture on Linux:** `compose.sensor.yml` runs SentryWatch as a sensor on a Linux host's network interface, as an ordinary user holding only `CAP_NET_RAW`. [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) covers both setups, what runs where, and why each privilege is there.

---

## Quick Start

### 1. Clone & Setup Backend

```bash
# Clone repo
git clone https://github.com/Nana-K-Yentumey/SentryWatch.git

# Navigate to the backend directory
cd SentryWatch/backend

# Create Python virtual environment
python3 -m venv venv
source venv/bin/activate

# Install Python dependencies
pip install -r requirements.txt
```

### 2. Configure Backend

```bash
# Find your network interface
ip link

# Edit configuration
nano .env.local
```

Update `.env.local`:

```env
# Required: signs login tokens. The API refuses to start without one of at
# least 32 characters (unless DEBUG=true). Generate one with:
#   python -c "import secrets; print(secrets.token_urlsafe(32))"
SECRET_KEY=<paste the generated value here>

# Password for the admin account created at first start (at least 12
# characters). Leave it out and a random one is printed once instead.
# ADMIN_PASSWORD=

# Addresses the dashboard is served from; browsers may call the API only
# from these. The default is the Vite dev server. '*' is refused.
CORS_ORIGINS=["http://localhost:5173","http://127.0.0.1:5173"]

NETWORK_INTERFACE=eth0
# Common names: eth0, ens33, enp0s3, wlan0

# Firewall integration (requires ufw installed)
UFW_ENABLED=false
# Automatic blocking is off by default; see "Auto-Blocking" before enabling it
AUTO_BLOCK_ENABLED=false
```

### 3. Initialize Backend Database

```bash
python scripts/load_signatures.py
```

### 4. Run Backend Server

Choose one option for packet-capture permissions:

**Option A: Run with sudo (Development)**

```bash
sudo venv/bin/uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

**Option B: Set `CAP_NET_RAW` capability (Recommended for production-like usage)**

```bash
# One-time setup
sudo setcap cap_net_raw+ep venv/bin/python3

# Run without sudo
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

**Option C: Use startup script**

```bash
chmod +x scripts/start_ids.sh
sudo ./scripts/start_ids.sh --dev
```

The API will be available at `http://localhost:8000`.

### 5. Setup Frontend

Open a new terminal:

```bash
# Navigate to the frontend directory
cd frontend

# Install Node.js dependencies
npm install

# Start the development server
npm run dev
```

The web interface will be available at `http://localhost:5173`.

> **Note**: The frontend connects to the backend at `http://localhost:8000` by default. You can change this URL at runtime in the System page of the web UI. If you serve the dashboard from another address, add that address to the backend's `CORS_ORIGINS`.

### 6. Authenticate & Start Detection

**Via the Web UI:**

1. Open `http://localhost:5173`
2. Log in as `admin`. On first start the backend creates this account with `ADMIN_PASSWORD`, or with a random password it prints once to the console (not to the log file).
3. Forgot it, or want to change it? Run `python -m app.cli set-password admin` in `backend/`.

**Via the API:**

```bash
# Log in as admin (ADMIN_PASSWORD, or the password printed at first start)
read -rsp "Admin password: " ADMIN_PASSWORD; echo
TOKEN=$(curl -s -X POST http://localhost:8000/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d "{\"username\": \"admin\", \"password\": \"$ADMIN_PASSWORD\"}" | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])")

# Start the detection engine
curl -X POST http://localhost:8000/api/v1/system/detection/start \
  -H "Authorization: Bearer $TOKEN"

# Check status
curl http://localhost:8000/api/v1/system/status \
  -H "Authorization: Bearer $TOKEN"
```

> **Upgrading from an older version?** Databases created before this change have `admin` / `admin123`. The backend now refuses to start until that password is changed: run `python -m app.cli set-password admin` first.

---

## Accessing the Application

| Interface              | URL                         | Description                   |
| ---------------------- | --------------------------- | ----------------------------- |
| **Web UI**             | http://localhost:5173       | SentryWatch IDS Console       |
| **API Docs (Swagger)** | http://localhost:8000/docs  | Interactive API documentation |
| **API Docs (ReDoc)**   | http://localhost:8000/redoc | Alternative API docs          |
| **API Health**         | http://localhost:8000/ping  | Simple health check           |

---

## Project Structure

```
ids-project/
├── backend/                      # Python/FastAPI backend
│   ├── app/
│   │   ├── main.py               # FastAPI application entry
│   │   ├── core/                 # Configuration, logging, and auth
│   │   │   ├── config.py         # Pydantic settings
│   │   │   ├── logging.py        # Loguru setup
│   │   │   └── auth.py           # JWT + Argon2 password hashing
│   │   ├── database/             # SQLAlchemy setup
│   │   ├── models/               # Database models (includes User)
│   │   ├── schemas/              # Pydantic schemas
│   │   ├── cli.py                # Command-line tools (replay)
│   │   ├── detection/            # Detection core (no I/O) and pcap replay
│   │   ├── services/             # Business logic
│   │   │   ├── sniffer.py        # Packet capture
│   │   │   ├── packet_decoder.py # Packet decoding shared by capture and replay
│   │   │   ├── parser.py         # Packet parsing
│   │   │   ├── matcher.py        # Signature matching
│   │   │   ├── detector.py       # Detection engine
│   │   │   ├── alert_manager.py  # Alert CRUD and aggregation
│   │   │   └── firewall.py       # UFW block/unblock/list
│   │   ├── api/                  # REST API routes
│   │   │   ├── deps.py           # FastAPI DI container
│   │   │   ├── auth_deps.py      # Auth dependency
│   │   │   └── routes/           # Endpoint definitions
│   │       ├── alerts.py     # Alert endpoints
│   │       ├── signatures.py # Signature endpoints
│   │       ├── system.py     # System control endpoints
│   │       ├── auth.py       # Authentication endpoints
│   │       └── firewall.py   # Firewall block/unblock endpoints
│   │   ├── signatures/           # JSON signature files
│   │   └── workers/              # Background workers
│   ├── data/                     # Database and logs
│   ├── scripts/                  # Utility scripts
│   ├── tests/                    # 174+ unit and integration tests
│   ├── requirements.txt
│   └── .env
│
├── frontend/                     # React/Vite web UI
│   ├── src/
│   │   ├── main.jsx              # React entry point
│   │   ├── App.jsx               # Router and layout
│   │   ├── api/                  # Backend API client
│   │   │   ├── client.js         # Fetch wrapper (configurable base URL)
│   │   │   ├── alerts.js         # Alert API calls
│   │   │   ├── signatures.js     # Signature API calls
│   │   │   ├── system.js         # System API calls
│   │   │   └── format.js         # Formatting helpers
│   │   ├── pages/                # Route pages
│   │   │   ├── Dashboard.jsx     # Live stats and overview
│   │   │   ├── Alerts.jsx        # Paginated alert list
│   │   │   ├── AlertDetail.jsx   # Single alert view
│   │   │   ├── Signatures.jsx    # Signature CRUD
│   │   │   └── SystemPage.jsx    # Engine control and config
│   │   ├── components/           # Reusable UI components
│   │   │   ├── NavRail.jsx       # Sidebar navigation
│   │   │   ├── PulseStrip.jsx    # Animated status indicator
│   │   │   ├── ConnectionBanner.jsx
│   │   │   ├── Panel.jsx         # Card container
│   │   │   ├── Modal.jsx         # Overlay dialog
│   │   │   ├── SignatureForm.jsx # Signature editor form
│   │   │   ├── SeverityBadge.jsx
│   │   │   ├── StatusBadge.jsx
│   │   │   ├── StatTile.jsx
│   │   │   └── EmptyState.jsx
│   │   ├── hooks/
│   │   │   └── usePolling.js     # Auto-polling with tab visibility
│   │   └── styles/
│   │       ├── tokens.css        # Design tokens (dark theme)
│   │       └── components.css    # Component styles
│   ├── public/
│   │   ├── favicon.svg
│   │   └── icons.svg
│   ├── index.html
│   ├── vite.config.js
│   └── package.json
│
├── README.md
```

---

## Web UI Pages

| Page             | Route         | Description                                                                                                            |
| ---------------- | ------------- | ---------------------------------------------------------------------------------------------------------------------- |
| **Dashboard**    | `/`           | Live detection status, alert stats, severity bar chart, top source IPs, most triggered signatures, recent alerts       |
| **Alerts**       | `/alerts`     | Paginated alert table with severity/status/source IP filters, inline status change, and delete                         |
| **Alert Detail** | `/alerts/:id` | Full alert details, payload snippet, connection info, signature info, status change                                    |
| **Signatures**   | `/signatures` | Signature CRUD table with enable/disable toggle, edit modal, create modal, category/severity filters                   |
| **Firewall**     | `/firewall`   | Blocked addresses, manual block and unblock, and when automatic blocks expire                                          |
| **Evaluation**   | `/evaluation` | Measured results on the lab recordings: original rules against the current engine, by ATT&CK technique, by recording and false alarms by rule |
| **System**       | `/system`     | Detection engine start/stop, reload signatures, network info, config display, alert cleanup, backend URL configuration |

The UI polls the backend at configurable intervals (dashboards polls every 4–5s). Polling pauses automatically when the browser tab is hidden.

---

## Backend API Endpoints

> All endpoints under `/api/v1/*` except `/auth/login` require a JWT Bearer token in the `Authorization` header.

### Authentication

| Method | Endpoint                | Description                                  |
| ------ | ----------------------- | -------------------------------------------- |
| POST   | `/api/v1/auth/login`    | Login, get JWT token (no token needed)       |
| POST   | `/api/v1/auth/register` | Add a user (needs a logged-in user's token)  |
| GET    | `/api/v1/auth/me`       | Get current user details                     |

### System Control

| Method | Endpoint                           | Description        |
| ------ | ---------------------------------- | ------------------ |
| GET    | `/api/v1/system/health`            | Health check       |
| GET    | `/api/v1/system/status`            | System status      |
| GET    | `/api/v1/system/network`           | Network interfaces |
| GET    | `/api/v1/system/config`            | Current config     |
| POST   | `/api/v1/system/detection/start`   | Start detection    |
| POST   | `/api/v1/system/detection/stop`    | Stop detection     |
| POST   | `/api/v1/system/signatures/reload` | Reload signatures  |

### Alerts

| Method | Endpoint                     | Description                     |
| ------ | ---------------------------- | ------------------------------- |
| GET    | `/api/v1/alerts`             | List alerts (paginated)         |
| GET    | `/api/v1/alerts/{id}`        | Get alert details               |
| PATCH  | `/api/v1/alerts/{id}/status` | Update alert status             |
| DELETE | `/api/v1/alerts/{id}`        | Delete alert                    |
| GET    | `/api/v1/alerts/stats`       | Alert statistics                |
| POST   | `/api/v1/alerts/cleanup`     | Delete alerts older than N days |

### Signatures

| Method | Endpoint                         | Description               |
| ------ | -------------------------------- | ------------------------- |
| GET    | `/api/v1/signatures`             | List signatures           |
| POST   | `/api/v1/signatures`             | Create signature          |
| GET    | `/api/v1/signatures/{id}`        | Get signature             |
| PUT    | `/api/v1/signatures/{id}`        | Update signature          |
| DELETE | `/api/v1/signatures/{id}`        | Delete signature          |
| POST   | `/api/v1/signatures/{id}/toggle` | Toggle enabled            |
| GET    | `/api/v1/signatures/categories`  | List signature categories |

### Firewall

| Method | Endpoint                        | Description                      |
| ------ | ------------------------------- | -------------------------------- |
| POST   | `/api/v1/firewall/block`        | Block an IP via ufw + DB record  |
| DELETE | `/api/v1/firewall/unblock/{ip}` | Remove a ufw deny rule for an IP |
| GET    | `/api/v1/firewall/blocked`      | List all currently blocked IPs   |

The firewall endpoints require a JWT Bearer token. With automatic blocking switched on, the detection engine blocks sources itself under the rules in [Auto-Blocking](#auto-blocking); its blocks appear in `GET /api/v1/firewall/blocked` with an `expires_at` time. The ufw command only runs when `UFW_ENABLED=true`.

---

## Usage Examples

> **Note**: All API endpoints (except `/`, `/ping` and `/auth/login`) require a JWT Bearer token in the `Authorization` header. New users are added by a logged-in user; there is no public sign-up.

### Authentication

```bash
# Log in and capture the token
read -rsp "Admin password: " ADMIN_PASSWORD; echo
TOKEN=$(curl -s -X POST http://localhost:8000/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d "{\"username\": \"admin\", \"password\": \"$ADMIN_PASSWORD\"}" | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])")

# Add a user (needs a logged-in user's token)
curl -X POST http://localhost:8000/api/v1/auth/register \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"username": "analyst", "password": "<a strong password>"}'

# Check your auth status
curl http://localhost:8000/api/v1/auth/me \
  -H "Authorization: Bearer $TOKEN"
```

### Start Detection

```bash
curl -X POST http://localhost:8000/api/v1/system/detection/start \
  -H "Authorization: Bearer $TOKEN"

# Check status
curl http://localhost:8000/api/v1/system/status \
  -H "Authorization: Bearer $TOKEN"
```

### View Alerts

```bash
# Get all alerts
curl http://localhost:8000/api/v1/alerts \
  -H "Authorization: Bearer $TOKEN"

# Filter by severity
curl "http://localhost:8000/api/v1/alerts?severity=critical" \
  -H "Authorization: Bearer $TOKEN"

# Get alert statistics
curl http://localhost:8000/api/v1/alerts/stats \
  -H "Authorization: Bearer $TOKEN"
```

### Manage Signatures

```bash
# Create a new signature
curl -X POST http://localhost:8000/api/v1/signatures \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN" \
  -d '{
    "name": "Custom SSH Alert",
    "description": "Detect SSH connections",
    "protocol": "tcp",
    "dest_port": "22",
    "severity": "medium",
    "category": "monitoring"
  }'

# Toggle signature on/off
curl -X POST http://localhost:8000/api/v1/signatures/1/toggle \
  -H "Authorization: Bearer $TOKEN"
```

### Firewall Management

```bash
# Block an IP address (adds ufw deny rule + database record)
curl -X POST http://localhost:8000/api/v1/firewall/block \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"ip_address": "192.168.1.100", "reason": "Suspicious activity"}'

# Remove a block
curl -X DELETE http://localhost:8000/api/v1/firewall/unblock/192.168.1.100 \
  -H "Authorization: Bearer $TOKEN"

# List all blocked IPs
curl http://localhost:8000/api/v1/firewall/blocked \
  -H "Authorization: Bearer $TOKEN"
```

### Auto-Blocking

Automatic blocking is **off by default**. When switched on (`AUTO_BLOCK_ENABLED=true`), a detection blocks its source in UFW only if all of these hold:

- **Unspoofable evidence:** it comes from an **established TCP connection**, which a forged source address can't complete. Port scans and host sweeps therefore never cause a block.
- **Serious enough:** its severity is at least `AUTO_BLOCK_MIN_SEVERITY` (default `high`).
- **Not protected:** its source isn't the sensor itself, its gateway, or in `AUTO_BLOCK_ALLOWLIST`.
- **Within the limit:** fewer than `AUTO_BLOCK_MAX_PER_MINUTE` (default 10) blocks were made in the last minute.

How blocks are made:

- **Rule first:** the rule goes first (`ufw insert 1 deny from <ip>`), so earlier `allow` rules can't override it.
- **Only if applied:** a block is only recorded if UFW applied it.
- **Expiry:** automatic blocks expire after `AUTO_BLOCK_TTL_SECONDS` (default one hour).
- **Still inspected:** blocked sources keep being inspected and alerted on.

The engine status counts every decision and its reason. The full rules, and how each defends against abuse, are in [docs/RESPONSE.md](docs/RESPONSE.md). The lab's `spoofing` recording checks them: a decoy scan forged from two innocent hosts never gets them blocked.

The old `AUTO_BLOCK_CRITICAL=true` is still accepted, and means blocking switched on with a minimum severity of `critical`.

### Alert Log (JSON Lines)

Each new alert is also appended to `data/alerts.jsonl` as one JSON object per line, so log collectors and SIEMs can pick alerts up. Field names follow Suricata's `eve.json` alert events. Set `ALERT_LOG_FILE` to change the path, or to an empty value to switch the log off.

```json
{"timestamp": "2026-12-13T10:15:02.418+00:00", "event_type": "alert", "alert_id": "6f1c…",
 "src_ip": "172.28.0.10", "src_port": null, "dest_ip": "172.28.0.20", "dest_port": null, "proto": "TCP",
 "alert": {"signature": "Port scan", "signature_id": "9b2e…", "category": "reconnaissance",
           "severity": "medium", "detector": "behaviour"},
 "attck_ids": ["T1046"], "evidence": {"distinct_ports": 15, "window_s": 10.0, "established_share": 0.0,
 "sample_ports": [21, 22, 23, 25, 53, 80, 110, 111, 135, 139]}}
```

(Shown across several lines here; in the file each event is on one line.)

- **One line per new alert:** repeat detections folded into an open alert don't add lines.
- **Field meanings:** `alert.detector` is `content` for per-packet rules and `behaviour` for the [behaviour detectors](docs/DETECTIONS.md). `evidence` says why the detector fired.
- **Write failures:** a line that can't be written is logged and counted (`alert_log_failures` in the engine status), and detection carries on.

### Adding Custom Signatures

Edit `app/signatures/custom.json` and then reload:

```bash
curl -X POST http://localhost:8000/api/v1/system/signatures/reload \
  -H "Authorization: Bearer $TOKEN"
```

### Replaying a Recorded Capture

Run a `.pcap` or `.pcapng` file through the detection rules without capturing live traffic. This needs no root access and also works on Windows and macOS. From `backend/` with the virtual environment active:

```bash
python -m app.cli replay capture.pcap --output detections.jsonl
```

- Rules are read from `app/signatures/` (`--rules-dir` to change), not from the database.
- Each detection is one JSON object per line, timestamped with the packet's original capture time. Without `--output`, detections go to stdout.
- A summary (packets read, detections, packets per second) goes to stderr.
- Every packet is inspected: unlike live capture, replay doesn't skip this machine's own traffic or blocked addresses, because neither applies to the recorded network.
- Exit code `0` means success; `1` means the capture or rules couldn't be read, or the output couldn't be written.

To see a capture's alerts in the dashboard instead, load it into the database:

```bash
python -m app.cli load-capture ../lab/captures/baseline/capture.pcap
```

This feeds every packet to the live detection engine, using the rules in the database. The alerts keep their original capture times, so they appear under the dates the traffic was recorded. Loading never blocks anything, whatever the automatic blocking settings say.

### Measuring Detection with the Attack Lab

[`lab/`](lab/README.md) holds an isolated Docker network that records labelled traffic: real attack tools (`nmap`, `hydra`, `sqlmap`) run against a victim while an office client generates normal traffic. The `evaluate` command scores the detection rules against a recording:

```bash
python lab/run_lab.py --output-dir lab/captures/my-run      # from the repository root, ~15 minutes
cd backend
python -m app.cli evaluate ../lab/captures/my-run --output report.md
```

The report gives recall (attacks detected), precision (alerts that point at a real attack), time to detect, and the false positives broken down by rule and by source. Committed recordings are in `lab/captures/`, and [docs/evaluation/](docs/evaluation/README.md) compares the per-packet rules with the behaviour detectors described in [docs/DETECTIONS.md](docs/DETECTIONS.md). `replay` and `evaluate` run what the live engine runs (`--engine v2`, the default); `--engine v1` runs the content rules alone.

**Compared with Suricata:** [docs/COMPARISON.md](docs/COMPARISON.md) scores Suricata 8 with the free ET Open rules on the same recordings, by the same rules. Across the five recordings:

- **Attacks detected:** SentryWatch 25 of 30, Suricata 23 of 30. Suricata only gets 23 when any alert during an attack counts, because most of its rules declare no ATT&CK technique.
- **False alarms on normal traffic:** SentryWatch 2, Suricata 88.
- **Each catches attacks the other misses:** Suricata catches slow scans and SSH password guessing; SentryWatch catches host sweeps and hand-written SQL injection.
- **Speed:** Suricata is about 2.5 times faster in this setup.
- **Home advantage:** SentryWatch was built and tuned in this lab, and the comparison says how that favours it.

`lab/run_suricata.py` runs Suricata, and `python -m app.cli compare` scores both.

---

## Running Tests

CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs all of the checks below on every pull request and on every push to `main`.

### Backend Tests and Checks

```bash
cd backend
source venv/bin/activate
pip install -r requirements-dev.txt   # adds ruff and mypy

pytest tests/ -v
ruff check . && ruff format --check .  # lint and formatting
mypy app/detection                     # strict type check of the detection core
python -m app.cli check-detections     # detection regression check (see below)

# Run a specific test file
pytest tests/test_utils/test_ip_utils.py -v

# Run with coverage report
pip install pytest-cov
pytest tests/ --cov=app --cov-report=term-missing
```

**Backend test layout:**

| Directory              | Contents                                                                                                               |
| ---------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| `tests/test_utils/`    | IP validation, CIDR matching, regex compilation & matching                                                             |
| `tests/test_services/` | Signature matcher (protocol/port/payload), alert manager (CRUD, aggregation, stats), firewall (UFW subprocess wrapper) |
| `tests/test_api/`      | System control, alert CRUD, signature CRUD, firewall block/unblock/list — all via TestClient                           |
| `tests/test_detection/`, `tests/test_evaluation/`, `tests/test_response/` | Detectors, connection tracking, replay, scoring, the comparison report, the response policy |

Tests use an in-memory SQLite database with per-test transaction rollback. The detection engine and permission checks are mocked so root access is never required.

### Detection Regression Check

`check-detections` replays every committed lab recording. It fails if an attack the committed baseline detects is no longer detected, or if false alarms rise. Improvements are recorded with `--write`. Details: [docs/evaluation/README.md](docs/evaluation/README.md#regression-check).

### Lab Script Tests

```bash
python -m pytest lab/tests   # from the repository root
```

### Frontend Checks

```bash
cd frontend
npm run lint    # Oxlint (React linting)
npm run build   # production build
```

---

## Permissions for Packet Capture

Run the server with elevated privileges or grant the `CAP_NET_RAW` capability to the Python interpreter:

```bash
# One-time: set capability on the venv Python
sudo setcap cap_net_raw+ep venv/bin/python3

# Development (quick): run with sudo
sudo venv/bin/uvicorn app.main:app --reload
```

---

## Testing with Kali Linux

From an attacker machine (e.g., Kali Linux):

```bash
# Port scan (triggers the Port scan detector: 15+ ports in 10 s)
nmap -sS <target_ip>

# Host sweep of a /24 (triggers the Host sweep detector: 10+ hosts in 10 s)
nmap -sn <target_network>/24

# SQL injection (triggers SQL Injection Attempt, URL-encoded or not)
curl --get --data-urlencode "id=1' OR '1'='1" "http://<target_ip>:8080/"
```

A single ping or a single connection no longer raises an alert; see [docs/DETECTIONS.md](docs/DETECTIONS.md). For repeatable, measured tests, use the [attack lab](lab/README.md).

---

## Troubleshooting

- **"Permission denied" on packet capture**: ensure `CAP_NET_RAW` is set or run with `sudo`.
- **No alerts generated**: check the System page in the web UI (or `GET /api/v1/system/status`), verify signatures are loaded (`GET /api/v1/signatures`), confirm the `.env` interface is correct, and ensure traffic flows through the monitored interface.
- **Frontend shows "Backend unreachable"**: ensure the backend server is running on port 8000, or update the API URL in the System page of the web UI.
- **Database errors**: remove `data/ids.db` and re-run `python scripts/load_signatures.py`.
