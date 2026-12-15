# Setting Up SentryWatch by Hand

The quickest way to try SentryWatch is the Docker demo ([README](../README.md#try-it-with-docker)); on a Linux host, the [sensor setup](DEPLOYMENT.md) runs it live in Docker. This guide installs it directly instead, which live capture with automatic blocking needs.

## System Requirements

- **Docker demo**: Docker only, on any OS (see [Try It with Docker](../README.md#try-it-with-docker))
- **OS**: Linux for live capture (tested on Ubuntu; CI tests Debian-based images)
- **Python**: 3.11+ (CI tests 3.13)
- **Node.js**: 22.12+, 24 or 26 (what the build tools support; CI and the Docker image use 26)
- **npm**: 10+
- **Root privileges** or `CAP_NET_RAW` capability for packet capture

## Install and Run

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
sudo setcap cap_net_raw+ep "$(readlink -f venv/bin/python3)"

# Run without sudo
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

`setcap` refuses symlinks, and a venv's `python3` is one, so the command resolves it to the real interpreter. That puts the capability on the system Python itself: every program run with it can open raw sockets. Do this only on a machine dedicated to SentryWatch. The Linux sensor image does the same, but inside a container where SentryWatch is the only program ([DEPLOYMENT.md](DEPLOYMENT.md)).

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

## Accessing the Application

| Interface              | URL                         | Description                   |
| ---------------------- | --------------------------- | ----------------------------- |
| **Web UI**             | http://localhost:5173       | SentryWatch IDS Console       |
| **API Docs (Swagger)** | http://localhost:8000/docs  | Interactive API documentation |
| **API Docs (ReDoc)**   | http://localhost:8000/redoc | Alternative API docs          |
| **API Health**         | http://localhost:8000/ping  | Simple health check           |

## Permissions for Packet Capture

Run the server with elevated privileges or grant the `CAP_NET_RAW` capability to the Python interpreter:

```bash
# One-time: set capability on the venv Python
sudo setcap cap_net_raw+ep "$(readlink -f venv/bin/python3)"

# Development (quick): run with sudo
sudo venv/bin/uvicorn app.main:app --reload
```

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

A single ping or a single connection no longer raises an alert; see [docs/DETECTIONS.md](DETECTIONS.md). For repeatable, measured tests, use the [attack lab](../lab/README.md).

## Troubleshooting

- **"Permission denied" on packet capture**: ensure `CAP_NET_RAW` is set or run with `sudo`.
- **No alerts generated**: check the System page in the web UI (or `GET /api/v1/system/status`), verify signatures are loaded (`GET /api/v1/signatures`), confirm the `.env` interface is correct, and ensure traffic flows through the monitored interface.
- **Frontend shows "Backend unreachable"**: ensure the backend server is running on port 8000, or update the API URL in the System page of the web UI.
- **Database errors**: remove `data/ids.db` and re-run `python scripts/load_signatures.py`.
