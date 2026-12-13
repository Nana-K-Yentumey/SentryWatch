"""
Reading detection signatures from the JSON rule files.

Shared by the database loader script and offline replay, so both
interpret the rule files the same way.
"""

import json
from pathlib import Path

from app.core.enums import ProtocolType, SeverityLevel
from app.core.logging import ids_logger
from app.models.signature import Signature

# Files are read in this order; when two rules share a name, the first wins.
SIGNATURE_FILE_NAMES = ("default.json", "custom.json")


def load_signatures_from_file(filepath: Path) -> list:
    """
    Load signatures from a JSON file.

    Args:
        filepath: Path to JSON file

    Returns:
        list: List of signature dictionaries
    """
    if not filepath.exists():
        ids_logger.warning(f"Signature file not found: {filepath}")
        return []

    try:
        with open(filepath, "r") as f:
            data = json.load(f)

        signatures = data.get("signatures", [])
        ids_logger.info(f"Loaded {len(signatures)} signatures from {filepath.name}")
        return signatures

    except json.JSONDecodeError as e:
        ids_logger.error(f"Invalid JSON in {filepath}: {e}")
        return []
    except Exception as e:
        ids_logger.error(f"Error loading {filepath}: {e}")
        return []


def create_signature_from_dict(data: dict) -> Signature:
    """
    Create a Signature model instance from dictionary.

    Args:
        data: Signature data dictionary

    Returns:
        Signature: Model instance
    """
    # Map severity string to enum
    severity_map = {
        "low": SeverityLevel.LOW,
        "medium": SeverityLevel.MEDIUM,
        "high": SeverityLevel.HIGH,
        "critical": SeverityLevel.CRITICAL,
    }

    # Map protocol string to enum
    protocol_map = {
        "tcp": ProtocolType.TCP,
        "udp": ProtocolType.UDP,
        "icmp": ProtocolType.ICMP,
        "any": ProtocolType.ANY,
    }

    return Signature(
        name=data["name"],
        description=data.get("description"),
        protocol=protocol_map.get(
            data.get("protocol", "any").lower(), ProtocolType.ANY
        ),
        source_ip=data.get("source_ip"),
        source_port=data.get("source_port"),
        dest_ip=data.get("dest_ip"),
        dest_port=data.get("dest_port"),
        tcp_flags=data.get("tcp_flags"),
        pattern=data.get("pattern"),
        severity=severity_map.get(
            data.get("severity", "medium").lower(), SeverityLevel.MEDIUM
        ),
        enabled=data.get("enabled", True),
        category=data.get("category"),
        reference=data.get("reference"),
        applies_to=data.get("applies_to"),
        attck_ids=data.get("attck_ids"),
    )
