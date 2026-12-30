"""
Data for the browser demo: what the API returns after replaying recordings.

The demo on GitHub Pages has no backend. The dashboard answers its own
requests from this data, so everything it shows is what the real engine
produced from the lab recordings. The export uses its own in-memory
database: it never touches the configured one, the alert log or a firewall.
"""

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from uuid import NAMESPACE_URL, uuid5

from scapy.utils import PcapReader
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.core.config import Settings
from app.database.base import Base
from app.database.init_db import sync_behaviour_detectors
from app.models import alert as _alert  # noqa: F401  registers every table with Base
from app.models import blocked_ip, packet, user  # noqa: F401
from app.models.alert import Alert
from app.models.signature import Signature
from app.schemas.alert import AlertResponse
from app.schemas.signature import SignatureResponse
from app.services.detector import DetectionEngine
from app.services.packet_decoder import decode_packet
from app.services.signature_files import SIGNATURE_FILE_NAMES, create_signature_from_dict

# Shown where the dashboard names the interface it watches.
SOURCE_LABEL = "recorded lab traffic"
_COUNTERS = (
    "packets_processed",
    "alerts_generated",
    "packets_dropped_queue_full",
    "connection_evictions",
)


def build_demo_data(
    recording_dirs: Sequence[Path], rules_dir: Path, evaluation: dict[str, Any]
) -> dict[str, Any]:
    """
    Replay recordings and collect what the dashboard's API calls would return.

    IDs and record times are derived from the content, so the same recordings
    and rules always give the same data.

    Args:
        recording_dirs: Directories holding a capture.pcap each
        rules_dir: Directory holding the signature files
        evaluation: The evaluation summary (app/evaluation/results.json)

    Returns:
        dict: status, network, config, signatures, alerts and evaluation

    Raises:
        FileNotFoundError: If a recording has no capture.pcap
    """
    alerts: list[dict[str, Any]] = []
    signatures: list[dict[str, Any]] = []
    totals = dict.fromkeys(_COUNTERS, 0)
    loaded = 0
    for directory in recording_dirs:
        with _fresh_database(rules_dir) as db:
            engine = DetectionEngine.for_replay()
            engine.alert_manager.alert_log = None
            loaded = engine.load_signatures(db)
            _replay(directory / "capture.pcap", engine, db)
            status = engine.get_status()
            for counter in _COUNTERS:
                totals[counter] += status[counter]
            rows = db.query(Alert).order_by(Alert.timestamp, Alert.source_ip, Alert.dest_ip).all()
            alerts += [_alert_json(row, directory.name, i) for i, row in enumerate(rows)]
            if not signatures:
                rules = db.query(Signature).order_by(Signature.name).all()
                signatures = [_signature_json(rule) for rule in rules]

    alerts.sort(key=lambda a: a["timestamp"], reverse=True)
    recorded_from = alerts[-1]["timestamp"] if alerts else None
    for rule in signatures:
        rule["created_at"] = rule["updated_at"] = recorded_from
    return {
        "status": _status(totals, loaded),
        "network": {
            "available_interfaces": [],
            "current_interface": SOURCE_LABEL,
            "capture_filter": _default("CAPTURE_FILTER"),
            "has_root_privileges": False,
        },
        "config": _config(),
        "signatures": signatures,
        "alerts": alerts,
        "evaluation": evaluation,
    }


def write_demo_data(path: Path, data: dict[str, Any]) -> None:
    """Write demo data as compact JSON, creating the directory if needed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8", newline="\n")


def _fresh_database(rules_dir: Path) -> Session:
    """An in-memory database holding the built-in rules and detectors."""
    engine = create_engine("sqlite://", poolclass=StaticPool)
    Base.metadata.create_all(engine)
    db = Session(engine, autoflush=False)
    for name in SIGNATURE_FILE_NAMES:
        path = rules_dir / name
        if path.is_file():
            for entry in json.loads(path.read_text(encoding="utf-8")).get("signatures", []):
                db.add(create_signature_from_dict(entry))
    sync_behaviour_detectors(db)
    db.commit()
    return db


def _replay(capture: Path, engine: DetectionEngine, db: Session) -> None:
    with PcapReader(str(capture)) as reader:
        for raw in reader:
            captured = decode_packet(raw)
            if captured is not None:
                engine.process_packet(captured, db)
                # As the live writer does: repeats are folded into an alert by
                # its stored last-seen time, so that must be up to date.
                db.flush()
    db.commit()


def _stable_id(kind: str, name: str) -> str:
    return str(uuid5(NAMESPACE_URL, f"sentrywatch-demo/{kind}/{name}"))


def _alert_json(row: Alert, recording: str, index: int) -> dict[str, Any]:
    data = AlertResponse.model_validate(row).model_dump(mode="json")
    data["id"] = _stable_id("alert", f"{recording}/{index}")
    data["signature_id"] = _stable_id("signature", str(data["signature_name"]))
    data["created_at"] = data["timestamp"]
    return data


def _signature_json(row: Signature) -> dict[str, Any]:
    data = SignatureResponse.model_validate(row).model_dump(mode="json")
    data["id"] = _stable_id("signature", data["name"])
    return data


def _default(setting: str) -> Any:
    # The defaults, not this machine's settings: the data is published.
    return Settings.model_fields[setting].default


def _status(totals: dict[str, int], signatures_loaded: int) -> dict[str, Any]:
    return {
        "app_name": _default("APP_NAME"),
        "version": _default("APP_VERSION"),
        "detection_running": False,
        "signatures_loaded": signatures_loaded,
        **totals,
        "connections_tracked": 0,
        "alert_log_failures": 0,
        "response_decisions": {},
        "auto_block_failures": 0,
        "capture_error": None,
        "uptime_seconds": 0,
        "network_interface": SOURCE_LABEL,
        "capture_filter": _default("CAPTURE_FILTER"),
        "has_capture_permissions": False,
        "start_time": None,
    }


def _config() -> dict[str, Any]:
    return {
        "app_name": _default("APP_NAME"),
        "version": _default("APP_VERSION"),
        "debug": _default("DEBUG"),
        "network_interface": SOURCE_LABEL,
        "capture_filter": _default("CAPTURE_FILTER"),
        "capture_timeout": _default("CAPTURE_TIMEOUT"),
        "log_level": _default("LOG_LEVEL"),
        "alert_retention_days": _default("ALERT_RETENTION_DAYS"),
        "api_prefix": _default("API_PREFIX"),
    }
