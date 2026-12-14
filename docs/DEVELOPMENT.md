# Developing SentryWatch

## Project Structure

```
SentryWatch/
├── backend/                 Python API and detection engine (FastAPI, Scapy, SQLAlchemy)
│   ├── app/
│   │   ├── detection/       Detection core: behaviour detectors, content rules, connection tracking, replay
│   │   ├── response/        Automatic response policy (docs/RESPONSE.md)
│   │   ├── evaluation/      Scoring against labelled recordings, reports, the Suricata comparison
│   │   ├── services/        Capture, parsing, the live engine, alerts, firewall
│   │   ├── api/             REST routes
│   │   ├── core/            Settings, logging, auth, start-up checks
│   │   ├── database/, models/, schemas/
│   │   ├── signatures/      Content rule files (JSON)
│   │   └── cli.py           replay, load-capture, evaluate, compare, check-detections, …
│   ├── alembic/             Database migrations, run at start-up
│   ├── tests/
│   └── Dockerfile           Default image, and the "sensor" target for live capture
├── frontend/                React dashboard (Vite), served by nginx in Docker
├── lab/                     Docker attack lab, recordings and the Suricata runner
├── docs/                    Design, detections, evaluation, deployment
├── compose.demo.yml         One-command demo (any OS)
├── compose.sensor.yml       Live sensor (Linux)
└── .github/workflows/ci.yml
```

## Running Tests

CI ([`.github/workflows/ci.yml`](../.github/workflows/ci.yml)) runs all of the checks below on every pull request and on every push to `main`.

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

`check-detections` replays every committed lab recording. It fails if an attack the committed baseline detects is no longer detected, or if false alarms rise. Improvements are recorded with `--write`. Details: [docs/evaluation/README.md](evaluation/README.md#regression-check).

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
