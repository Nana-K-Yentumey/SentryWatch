# Using SentryWatch

The dashboard's pages, the REST API, and the features behind them: automatic blocking, the alert log, custom rules, replaying captures and measuring detection with the attack lab.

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

## Backend API Endpoints

> All endpoints under `/api/v1/*` except `/auth/login` require a JWT Bearer token in the `Authorization` header.

### Authentication

| Method | Endpoint                | Description                                  |
| ------ | ----------------------- | -------------------------------------------- |
| POST   | `/api/v1/auth/login`    | Login, get JWT token (no token needed)       |
| POST   | `/api/v1/auth/register` | Add a user (needs a logged-in user's token)  |
| GET    | `/api/v1/auth/me`       | Get current user details                     |
| PATCH  | `/api/v1/auth/me/password` | Change your own password                  |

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

### Evaluation

| Method | Endpoint              | Description                                                                 |
| ------ | --------------------- | --------------------------------------------------------------------------- |
| GET    | `/api/v1/evaluation`  | Measured detection results on the lab recordings (the Evaluation page's data) |

The full, interactive API reference is at `/docs` on a running backend (Swagger UI).

## Usage Examples

> **Note**: All API endpoints (except `/`, `/ping` and `/auth/login`) require a JWT Bearer token in the `Authorization` header. New users are added by a logged-in user; there is no public sign-up.

**Login protection:**
- **Throttling:** after 5 failed logins for one username from one address within 15 minutes, or 20 from one address across any usernames, further attempts get `429 Too Many Requests` with a `Retry-After` header. The counts are kept in memory by each API process and reset when it restarts.
- **Behind a reverse proxy,** the API sees the proxy's address, so all clients share one count, unless uvicorn trusts the proxy: set `FORWARDED_ALLOW_IPS` to its address. The Docker demo does this. The Linux sensor's proxy connects from 127.0.0.1, which uvicorn trusts by default.
- **Passwords** need at least 12 characters, whether set through the API, the dashboard or the CLI. Accounts with older, shorter passwords can still log in.
- **Changing a password ends every session** of that user. The response carries a new token for the session that made the change. `python -m app.cli set-password` ends them too.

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

If capture fails while running, for example because the interface goes down, detection stops: the status shows `detection_running: false` and the reason in `capture_error`, and detection can be started again. A start request while detection is already running gets `400 Detection is already running`.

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

The engine status counts every decision and its reason. The full rules, and how each defends against abuse, are in [docs/RESPONSE.md](RESPONSE.md). The lab's `spoofing` recording checks them: a decoy scan forged from two innocent hosts never gets them blocked.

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
- **Field meanings:** `alert.detector` is `content` for per-packet rules and `behaviour` for the [behaviour detectors](DETECTIONS.md). `evidence` says why the detector fired.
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

[`lab/`](../lab/README.md) holds an isolated Docker network that records labelled traffic: real attack tools (`nmap`, `hydra`, `sqlmap`) run against a victim while an office client generates normal traffic. The `evaluate` command scores the detection rules against a recording:

```bash
python lab/run_lab.py --output-dir lab/captures/my-run      # from the repository root, ~15 minutes
cd backend
python -m app.cli evaluate ../lab/captures/my-run --output report.md
```

The report gives recall (attacks detected), precision (alerts that point at a real attack), time to detect, and the false positives broken down by rule and by source. Committed recordings are in `lab/captures/`, and [docs/evaluation/](evaluation/README.md) compares the per-packet rules with the behaviour detectors described in [docs/DETECTIONS.md](DETECTIONS.md). `replay` and `evaluate` run what the live engine runs (`--engine v2`, the default); `--engine v1` runs the content rules alone.

**Compared with Suricata:** [docs/COMPARISON.md](COMPARISON.md) scores Suricata 8 with the free ET Open rules on the same recordings, by the same rules. Across the six recordings:

- **Attacks detected:** SentryWatch 30 of 34, Suricata 24 of 34. Suricata only gets 24 when any alert during an attack counts, because most of its rules declare no ATT&CK technique.
- **False alarms on normal traffic:** SentryWatch 2, Suricata 123.
- **Each catches attacks the other misses:** Suricata catches slow scans; SentryWatch catches host sweeps, hand-written SQL injection, and SSH password guessing that opens few connections.
- **Speed:** Suricata is about 2.5 times faster in this setup.
- **Home advantage:** SentryWatch was built and tuned in this lab, and the comparison says how that favours it.

`lab/run_suricata.py` runs Suricata, and `python -m app.cli compare` scores both.
