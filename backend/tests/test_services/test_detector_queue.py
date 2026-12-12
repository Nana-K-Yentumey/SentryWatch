"""
Tests for packet-queue overflow accounting in DetectionEngine.

A packet dropped because the queue is full was never inspected, so the
engine must count every such drop and report it in its status.
"""

from unittest.mock import patch

import pytest

from app.services.detector import DetectionEngine
from app.services.sniffer import CapturedPacket


@pytest.fixture
def running_detector(monkeypatch: pytest.MonkeyPatch) -> DetectionEngine:
    """A detector with a one-slot queue, marked running without capturing."""
    monkeypatch.setattr("app.services.detector.settings.MAX_PACKET_BUFFER", 1)
    detector = DetectionEngine()
    detector.is_running = True
    return detector


def make_captured() -> CapturedPacket:
    return CapturedPacket(
        timestamp=1000.0,
        protocol="TCP",
        source_ip="10.0.0.99",
        source_port=40000,
        dest_ip="192.168.1.10",
        dest_port=80,
        payload=b"",
        flags="S",
        icmp_type=None,
        icmp_code=None,
        raw_packet=b"\x00",
    )


class TestQueueFullDrops:
    def test_packets_beyond_capacity_are_counted(
        self, running_detector: DetectionEngine
    ):
        for _ in range(4):
            running_detector._on_packet_captured(make_captured())

        assert running_detector._packet_queue.qsize() == 1
        assert running_detector._stats.packets_dropped_queue_full == 3

    def test_status_reports_queue_full_drops(self, running_detector: DetectionEngine):
        for _ in range(3):
            running_detector._on_packet_captured(make_captured())

        assert running_detector.get_status()["packets_dropped_queue_full"] == 2

    def test_warning_is_logged_once_per_burst(self, running_detector: DetectionEngine):
        with patch("app.services.detector.ids_logger") as logger:
            running_detector._on_packet_captured(make_captured())  # fills queue
            running_detector._on_packet_captured(make_captured())  # burst 1
            running_detector._on_packet_captured(make_captured())  # burst 1
            running_detector._packet_queue.get_nowait()
            running_detector._on_packet_captured(make_captured())  # accepted
            running_detector._on_packet_captured(make_captured())  # burst 2

        assert logger.warning.call_count == 2

    def test_reset_clears_queue_full_drops(self, running_detector: DetectionEngine):
        running_detector._on_packet_captured(make_captured())
        running_detector._on_packet_captured(make_captured())

        running_detector._stats.reset()

        assert running_detector._stats.packets_dropped_queue_full == 0
