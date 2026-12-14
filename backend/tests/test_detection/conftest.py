"""Shared helpers for detection-core tests."""

from pathlib import Path

import pytest
from scapy.packet import Packet

from app.services.packet_decoder import decode_packet
from app.services.parser import PacketParser, ParsedPacket

REPO_RULES_DIR = Path(__file__).resolve().parents[2] / "app" / "signatures"


def parse(packet: Packet, timestamp: float = 1700000000.0) -> ParsedPacket:
    """Run a Scapy packet through the same decode and parse steps as capture."""
    packet.time = timestamp
    captured = decode_packet(packet)
    assert captured is not None, "test packet must be an IP packet"
    return PacketParser().parse(captured)


@pytest.fixture
def repo_rules_dir() -> Path:
    return REPO_RULES_DIR
