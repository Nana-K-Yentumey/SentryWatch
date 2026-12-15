"""Tests for automatic blocking in the live engine (docs/RESPONSE.md)."""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest
from scapy.layers.inet import IP, TCP
from scapy.packet import Raw
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.enums import ProtocolType, SeverityLevel
from app.database.init_db import sync_behaviour_detectors
from app.models.blocked_ip import BlockedIP
from app.models.signature import Signature
from app.response.config import response_settings_from
from app.response.policy import ResponsePolicy, ResponseSettings
from app.services.detector import DetectionEngine
from app.services.packet_decoder import decode_packet
from tests.conftest import sessions_on_test_database

ATTACKER, SERVER = "203.0.113.7", "10.0.0.20"
SQLI = b"GET /search?q=x%27+UNION+SELECT+1--+ HTTP/1.1\r\nHost: shop\r\n\r\n"


def captured(packet, t: float):
    packet.time = t
    return decode_packet(packet)


def handshake(dport: int, t: float, sport: int):
    return [
        captured(IP(src=ATTACKER, dst=SERVER) / TCP(sport=sport, dport=dport, flags="S"), t),
        captured(
            IP(src=SERVER, dst=ATTACKER) / TCP(sport=dport, dport=sport, flags="SA", ack=1),
            t + 0.001,
        ),
        captured(
            IP(src=ATTACKER, dst=SERVER) / TCP(sport=sport, dport=dport, flags="A", ack=1),
            t + 0.002,
        ),
    ]


def forged_handshake(dport: int, t: float, sport: int, source: str):
    """
    A handshake forged from someone else's address.

    The server's SYN-ACK goes to the real owner of the address, so the
    forger never learns its sequence number and has to guess in the ACK.
    """
    return [
        captured(IP(src=source, dst=SERVER) / TCP(sport=sport, dport=dport, flags="S"), t),
        captured(
            IP(src=SERVER, dst=source)
            / TCP(sport=dport, dport=sport, flags="SA", seq=987_654, ack=1),
            t + 0.001,
        ),
        captured(
            IP(src=source, dst=SERVER) / TCP(sport=sport, dport=dport, flags="A", ack=12345),
            t + 0.002,
        ),
        # The server rejects the wrong acknowledgement.
        captured(IP(src=SERVER, dst=source) / TCP(sport=dport, dport=sport, flags="R"), t + 0.003),
    ]


def request(payload: bytes, t: float, sport: int):
    return captured(
        IP(src=ATTACKER, dst=SERVER) / TCP(sport=sport, dport=8080, flags="PA") / Raw(payload), t
    )


@pytest.fixture
def engine(db_session: Session, monkeypatch: pytest.MonkeyPatch) -> DetectionEngine:
    monkeypatch.setattr("app.services.detector.settings.UFW_ENABLED", False)
    sync_behaviour_detectors(db_session)
    db_session.add(
        Signature(
            name="SQL injection (test)",
            protocol=ProtocolType.TCP,
            dest_port="8080",
            pattern=r"union\s+select",
            severity=SeverityLevel.CRITICAL,
            enabled=True,
            applies_to="http_request",
            attck_ids=["T1190"],
        )
    )
    db_session.commit()
    detector = DetectionEngine()
    detector._session_factory = sessions_on_test_database(db_session)
    detector._local_ips = {"127.0.0.1"}
    detector.response_policy = ResponsePolicy(ResponseSettings(enabled=True))
    detector.load_signatures(db_session)
    return detector


def feed(engine: DetectionEngine, db: Session, packets) -> None:
    """Write packets as the live engine does: one batch, then blocks applied in UFW."""
    engine._write_batch(packets)
    db.expire_all()


def blocked(db: Session) -> dict[str, BlockedIP]:
    return {str(b.ip_address): b for b in db.query(BlockedIP).all()}


class TestWhatGetsBlocked:
    def test_password_guessing_on_real_connections_is_blocked(self, engine, db_session):
        feed(engine, db_session, [p for i in range(10) for p in handshake(22, i * 2.0, 41000 + i)])

        block = blocked(db_session)[ATTACKER]
        assert block.reason == "Auto-block: Brute force"
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        assert now + timedelta(minutes=59) < block.expires_at <= now + timedelta(hours=1)
        assert engine.get_status()["response_decisions"]["BLOCK"] == 1
        assert engine.is_ip_blocked(ATTACKER)

    def test_forged_handshakes_never_get_their_address_blocked(self, engine, db_session):
        innocent = "198.51.100.9"
        packets = [p for i in range(20) for p in forged_handshake(22, i * 2.0, 41000 + i, innocent)]

        feed(engine, db_session, packets)

        assert blocked(db_session) == {}
        assert not engine.is_ip_blocked(innocent)

    def test_a_port_scan_is_never_blocked(self, engine, db_session):
        engine.response_policy = ResponsePolicy(ResponseSettings(enabled=True, min_severity="low"))
        syns = [
            captured(IP(src=ATTACKER, dst=SERVER) / TCP(sport=40000, dport=p, flags="S"), p * 0.1)
            for p in range(1, 31)
        ]

        feed(engine, db_session, syns)

        assert blocked(db_session) == {}
        assert engine.get_status()["response_decisions"]["NOT_ESTABLISHED"] >= 1

    def test_a_forged_attack_packet_without_a_handshake_is_not_blocked(self, engine, db_session):
        feed(engine, db_session, [request(SQLI, 0.0, sport=45000)])

        assert blocked(db_session) == {}
        assert engine.get_status()["response_decisions"]["NOT_ESTABLISHED"] == 1

    def test_the_same_attack_inside_a_real_connection_is_blocked(self, engine, db_session):
        feed(engine, db_session, handshake(8080, 0.0, 45000) + [request(SQLI, 0.01, sport=45000)])

        assert blocked(db_session)[ATTACKER].reason == "Auto-block: SQL injection (test)"

    def test_nothing_is_blocked_when_blocking_is_off(self, engine, db_session):
        engine.response_policy = ResponsePolicy(ResponseSettings(enabled=False))

        feed(engine, db_session, handshake(8080, 0.0, 45000) + [request(SQLI, 0.01, sport=45000)])

        assert blocked(db_session) == {}

    def test_a_blocked_source_keeps_raising_alerts_but_is_not_blocked_again(
        self, engine, db_session
    ):
        packets = handshake(8080, 0.0, 45000) + [request(SQLI, 0.01, sport=45000)]
        packets += handshake(8080, 1.0, 45001) + [request(SQLI, 1.01, sport=45001)]

        feed(engine, db_session, packets)

        decisions = engine.get_status()["response_decisions"]
        assert (decisions["BLOCK"], decisions["ALREADY_BLOCKED"]) == (1, 1)
        assert len(blocked(db_session)) == 1


class TestFirewall:
    def test_ufw_failure_records_no_block(self, engine, db_session, monkeypatch):
        monkeypatch.setattr("app.services.detector.settings.UFW_ENABLED", True)
        with patch("app.services.firewall.block_ip", return_value=False):
            feed(
                engine, db_session, handshake(8080, 0.0, 45000) + [request(SQLI, 0.01, sport=45000)]
            )

        assert blocked(db_session) == {}
        assert engine.get_status()["auto_block_failures"] == 1
        assert not engine.is_ip_blocked(ATTACKER)

    def test_ufw_success_is_recorded(self, engine, db_session, monkeypatch):
        monkeypatch.setattr("app.services.detector.settings.UFW_ENABLED", True)
        with patch("app.services.firewall.block_ip", return_value=True) as block:
            feed(
                engine, db_session, handshake(8080, 0.0, 45000) + [request(SQLI, 0.01, sport=45000)]
            )

        block.assert_called_once_with(ATTACKER)
        assert ATTACKER in blocked(db_session)


class TestExpiry:
    def add_block(self, db, ip: str, expires_in_minutes):
        expires = None
        if expires_in_minutes is not None:
            expires = datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(
                minutes=expires_in_minutes
            )
        db.add(BlockedIP(ip_address=ip, reason="test", alert_count=1, expires_at=expires))
        db.commit()

    def test_expired_automatic_blocks_are_removed(self, engine, db_session):
        self.add_block(db_session, "198.51.100.1", expires_in_minutes=-1)
        self.add_block(db_session, "198.51.100.2", expires_in_minutes=30)
        self.add_block(db_session, "198.51.100.3", expires_in_minutes=None)  # manual
        engine.load_blocked_ips(db_session)

        removed = engine.expire_blocks(db_session)

        assert removed == 1
        assert set(blocked(db_session)) == {"198.51.100.2", "198.51.100.3"}
        assert not engine.is_ip_blocked("198.51.100.1")

    def test_ufw_rule_is_removed_on_expiry(self, engine, db_session, monkeypatch):
        monkeypatch.setattr("app.services.detector.settings.UFW_ENABLED", True)
        self.add_block(db_session, "198.51.100.1", expires_in_minutes=-1)
        with patch("app.services.firewall.unblock_ip", return_value=True) as unblock:
            engine.expire_blocks(db_session)

        unblock.assert_called_once_with("198.51.100.1")

    def test_block_is_kept_if_ufw_cant_remove_it(self, engine, db_session, monkeypatch):
        monkeypatch.setattr("app.services.detector.settings.UFW_ENABLED", True)
        self.add_block(db_session, "198.51.100.1", expires_in_minutes=-1)
        with patch("app.services.firewall.unblock_ip", return_value=False):
            removed = engine.expire_blocks(db_session)

        assert removed == 0
        assert "198.51.100.1" in blocked(db_session)
        assert engine.auto_block_failures == 1


class TestProtection:
    def test_sensor_addresses_and_gateway_are_protected(self, monkeypatch):
        monkeypatch.setattr("app.services.detector.get_default_gateway", lambda: "10.9.9.9")
        monkeypatch.setattr("app.services.detector.get_local_ips", lambda: {"10.0.0.20"})

        engine = DetectionEngine()

        assert engine.response_policy.is_protected("10.9.9.9")
        assert engine.response_policy.is_protected("10.0.0.20")
        assert not engine.response_policy.is_protected(ATTACKER)


class TestSettings:
    def test_new_settings_are_used(self):
        settings = Settings(
            _env_file=None,
            AUTO_BLOCK_ENABLED=True,
            AUTO_BLOCK_MIN_SEVERITY="critical",
            AUTO_BLOCK_ALLOWLIST=["10.1.0.0/16"],
            AUTO_BLOCK_MAX_PER_MINUTE=3,
            AUTO_BLOCK_TTL_SECONDS=600,
        )

        response = response_settings_from(settings)

        assert response == ResponseSettings(
            enabled=True,
            min_severity="critical",
            allowlist=("10.1.0.0/16",),
            max_per_minute=3,
            ttl_seconds=600.0,
        )

    def test_old_setting_switches_blocking_on_for_critical_only(self):
        settings = Settings(_env_file=None, AUTO_BLOCK_CRITICAL=True)

        response = response_settings_from(settings)

        assert (response.enabled, response.min_severity) == (True, "critical")

    def test_off_by_default(self, monkeypatch):
        for name in ("AUTO_BLOCK_ENABLED", "AUTO_BLOCK_CRITICAL"):
            monkeypatch.delenv(name, raising=False)

        assert response_settings_from(Settings(_env_file=None)).enabled is False


class TestReplayEngine:
    def test_never_blocks_whatever_the_settings(self, monkeypatch):
        monkeypatch.setattr("app.core.config.settings.AUTO_BLOCK_ENABLED", True)

        engine = DetectionEngine.for_replay()

        assert engine.response_policy.settings.enabled is False

    def test_does_not_drop_packets_by_this_machines_addresses(self):
        assert DetectionEngine.for_replay()._local_ips == set()
