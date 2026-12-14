"""Reading Suricata's eve.json alerts as detections, so they can be scored."""

import json
from datetime import datetime
from pathlib import Path

from app.detection.models import Detection

# Suricata severities run from 1 (highest) to 4.
_SEVERITY = {1: "high", 2: "medium"}
_TIMESTAMP_FORMAT = "%Y-%m-%dT%H:%M:%S.%f%z"


class EveError(ValueError):
    """An eve.json file can't be read."""


def read_eve_alerts(path: Path) -> list[Detection]:
    """
    Read the alert events from a Suricata eve.json file.

    Each alert becomes a Detection named after its rule's message. The
    rule's sid and Suricata's own severity go in the evidence, and its
    ATT&CK techniques come from the rule's mitre_technique_id metadata, if
    it has any.

    Args:
        path: eve.json, one JSON object per line

    Returns:
        list: Detections in capture order

    Raises:
        EveError: If the file can't be read or a line isn't a valid event
    """
    detections = []
    try:
        with path.open(encoding="utf-8") as lines:
            for number, line in enumerate(lines, start=1):
                if not line.strip():
                    continue
                try:
                    event = json.loads(line)
                    if event.get("event_type") == "alert":
                        detections.append(_to_detection(event))
                except (ValueError, KeyError, TypeError) as e:
                    raise EveError(f"{path}, line {number}: {e}") from e
    except OSError as e:
        raise EveError(f"{path}: {e}") from e
    detections.sort(key=lambda detection: detection.timestamp)
    return detections


def _to_detection(event: dict) -> Detection:
    alert = event["alert"]
    metadata = alert.get("metadata") or {}
    return Detection(
        timestamp=datetime.strptime(event["timestamp"], _TIMESTAMP_FORMAT).timestamp(),
        detector="suricata",
        rule=alert["signature"],
        category=alert.get("category"),
        severity=_SEVERITY.get(alert.get("severity"), "low"),
        protocol=event.get("proto", "UNKNOWN"),
        src_ip=event["src_ip"],
        src_port=event.get("src_port"),
        dest_ip=event["dest_ip"],
        dest_port=event.get("dest_port"),
        evidence={"sid": alert["signature_id"], "suricata_severity": alert.get("severity")},
        attck_ids=tuple(metadata.get("mitre_technique_id") or ()),
    )
