"""
Writing alerts to a JSON Lines file for log pipelines and SIEMs.

Each new alert is appended as one JSON object on one line. Field names
follow Suricata's eve.json alert events (timestamp, event_type, src_ip,
dest_ip, proto, alert.signature, alert.severity), so tools that already
read Suricata can read SentryWatch, plus ATT&CK IDs and evidence.
"""

import json
from datetime import timezone
from pathlib import Path
from typing import Any

from app.core.logging import ids_logger
from app.models.alert import Alert
from app.models.signature import Signature


class AlertLog:
    """
    Appends alerts to a JSON Lines file.

    A failed write is logged and counted rather than raised: losing a log
    line must not stop detection. `failures` shows when lines are missing.
    """

    def __init__(self, path: Path):
        """
        Args:
            path: File to append to; its folder is created if needed
        """
        self._path = path
        self.failures = 0

    def write(self, alert: Alert, signature: Signature) -> None:
        """Append one alert as a JSON line."""
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            with open(self._path, "a", encoding="utf-8", newline="\n") as stream:
                stream.write(json.dumps(alert_event(alert, signature)) + "\n")
        except OSError as e:
            self.failures += 1
            ids_logger.error(f"Could not write alert {alert.id} to {self._path}: {e}")


def alert_event(alert: Alert, signature: Signature) -> dict[str, Any]:
    """
    Describe an alert as an eve.json-style event.

    Args:
        alert: Stored alert
        signature: Rule or behaviour detector that raised it

    Returns:
        dict: JSON-serialisable event
    """
    timestamp = alert.timestamp
    if timestamp is not None and timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    return {
        "timestamp": timestamp.isoformat() if timestamp else None,
        "event_type": "alert",
        "alert_id": alert.id,
        "src_ip": alert.source_ip,
        "src_port": alert.source_port,
        "dest_ip": alert.dest_ip,
        "dest_port": alert.dest_port,
        "proto": alert.protocol,
        "alert": {
            "signature": signature.name,
            "signature_id": signature.id,
            "category": signature.category,
            "severity": alert.severity.value if alert.severity else None,
            "detector": alert.detector_kind,
        },
        "attck_ids": list(alert.attck_ids or []),
        "evidence": alert.evidence or {},
    }
