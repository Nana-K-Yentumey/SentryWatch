"""
Tests for how DetectionEngine treats blocked and local sources: blocked
sources are still inspected; this machine's own traffic raises no alerts.
"""

import pytest
from sqlalchemy.orm import Session

from app.core.enums import ProtocolType, SeverityLevel
from app.models.blocked_ip import BlockedIP
from app.models.signature import Signature
from app.services.detector import DetectionEngine
from app.services.sniffer import CapturedPacket


@pytest.fixture
def detector() -> DetectionEngine:
    return DetectionEngine()


@pytest.fixture
def signature(db_session: Session) -> Signature:
    sig = Signature(
        name="TCP Anything",
        description=None,
        protocol=ProtocolType.ANY,
        source_ip=None,
        source_port=None,
        dest_ip=None,
        dest_port=None,
        tcp_flags=None,
        pattern=None,
        severity=SeverityLevel.MEDIUM,
        enabled=True,
        category="test",
    )
    db_session.add(sig)
    db_session.commit()
    return sig


def make_captured(source_ip: str = "10.0.0.99") -> CapturedPacket:
    return CapturedPacket(
        timestamp=1000.0,
        protocol="TCP",
        source_ip=source_ip,
        source_port=40000,
        dest_ip="192.168.1.10",
        dest_port=80,
        payload=b"GET / HTTP/1.1",
        flags="S",
        icmp_type=None,
        icmp_code=None,
        raw_packet=b"\x00\x01\x02",
    )


class TestBlockedSourcesStillInspected:
    """
    A firewall block doesn't stop the sensor capturing a source's packets,
    so the engine keeps inspecting them: ignoring them would only hide what
    a blocked attacker keeps trying (issue #15).
    """

    def test_blocked_source_is_still_matched_and_alerted(
        self, detector: DetectionEngine, db_session: Session, signature: Signature
    ):
        detector.load_signatures(db_session)
        with detector._blocked_lock:
            detector._blocked_ips.add("10.0.0.50")

        results = detector.process_packet(make_captured(source_ip="10.0.0.50"), db_session)

        assert len(results) == 1
        assert detector._stats.packets_processed == 1
        assert detector._stats.alerts_generated == 1

    def test_packets_from_blocked_sources_are_counted(
        self, detector: DetectionEngine, db_session: Session, signature: Signature
    ):
        detector.load_signatures(db_session)
        with detector._blocked_lock:
            detector._blocked_ips.add("10.0.0.50")

        detector.process_packet(make_captured(source_ip="10.0.0.50"), db_session)
        detector.process_packet(make_captured(source_ip="10.0.0.60"), db_session)

        assert detector._stats.packets_from_blocked_sources == 1
        assert detector.get_status()["packets_from_blocked_sources"] == 1

    def test_blocked_sources_are_queued_for_inspection(self, detector: DetectionEngine):
        detector.is_running = True
        with detector._blocked_lock:
            detector._blocked_ips.add("10.0.0.50")

        detector._on_packet_captured(make_captured(source_ip="10.0.0.50"))

        assert detector._packet_queue.qsize() == 1


class TestLocalIpFilter:
    """Packets originating from the local machine must be dropped before matching."""

    LOCAL_IPS = {"192.168.1.100", "127.0.0.1", "::1"}

    @pytest.fixture(autouse=True)
    def _patch_local_ips(self, detector: DetectionEngine):
        """Override the auto-detected local IPs with a known set for testing."""
        detector._local_ips = set(self.LOCAL_IPS)

    def test_local_source_packet_is_dropped(
        self, detector: DetectionEngine, db_session: Session, signature: Signature
    ):
        """Packet with source_ip matching a local IP must be dropped."""
        detector.load_signatures(db_session)
        pkt = make_captured(source_ip="192.168.1.100")
        results = detector.process_packet(pkt, db_session)

        assert results == []
        assert detector._stats.packets_dropped_local == 1
        assert detector._stats.packets_processed == 0
        assert detector._stats.alerts_generated == 0

    def test_loopback_source_is_dropped(
        self, detector: DetectionEngine, db_session: Session, signature: Signature
    ):
        """Loopback packets must also be filtered out."""
        detector.load_signatures(db_session)
        pkt = make_captured(source_ip="127.0.0.1")
        results = detector.process_packet(pkt, db_session)

        assert results == []
        assert detector._stats.packets_dropped_local == 1

    def test_external_source_passes_through(
        self, detector: DetectionEngine, db_session: Session, signature: Signature
    ):
        """Packet from an external (non-local) IP must be processed normally."""
        detector.load_signatures(db_session)
        pkt = make_captured(source_ip="10.0.0.99")
        results = detector.process_packet(pkt, db_session)

        assert len(results) == 1
        assert detector._stats.packets_processed == 1
        assert detector._stats.packets_dropped_local == 0


class TestContentRulesOnly:
    def test_behaviour_rows_are_not_loaded_into_the_matcher(
        self, detector: DetectionEngine, db_session: Session, signature: Signature
    ):
        from app.models.signature import KIND_BEHAVIOUR

        db_session.add(
            Signature(
                name="Port scan",
                protocol=ProtocolType.TCP,
                severity=SeverityLevel.MEDIUM,
                enabled=True,
                kind=KIND_BEHAVIOUR,
            )
        )
        db_session.commit()

        loaded = detector.load_signatures(db_session)

        assert loaded == 1
        assert [s.name for s in detector._signatures] == ["TCP Anything"]


class TestAutoBlockDefault:
    def test_critical_match_does_not_block_by_default(
        self, detector: DetectionEngine, db_session: Session
    ):
        db_session.add(
            Signature(
                name="Critical anything",
                protocol=ProtocolType.ANY,
                severity=SeverityLevel.CRITICAL,
                enabled=True,
            )
        )
        db_session.commit()
        detector.load_signatures(db_session)

        # Nothing patched: the engine's own default response settings apply.
        assert detector.response_policy.settings.enabled is False
        detector.process_packet(make_captured(source_ip="10.0.0.77"), db_session)

        assert db_session.query(BlockedIP).count() == 0
        assert not detector.is_ip_blocked("10.0.0.77")
