"""
Tests for how the live engine writes alerts and blocks to the database.

These use a real SQLite file rather than the shared test transaction, so
commits, rollbacks and savepoints behave as they do in production.
"""

from pathlib import Path
from unittest.mock import patch

import pytest
from sqlalchemy import create_engine
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker

from app.core.enums import ProtocolType, SeverityLevel
from app.database.base import Base
from app.database.init_db import sync_behaviour_detectors
from app.database.session import configure_sqlite
from app.models import alert, blocked_ip, packet, signature, user  # noqa: F401
from app.models.alert import Alert
from app.models.blocked_ip import BlockedIP
from app.models.signature import Signature
from app.response.policy import ResponsePolicy, ResponseSettings
from app.services.detector import DetectionEngine
from tests.test_services.test_detector_response import ATTACKER, SQLI, handshake, request


@pytest.fixture
def sessions(tmp_path: Path) -> sessionmaker:
    db_engine = create_engine(f"sqlite:///{tmp_path / 'ids.db'}")
    configure_sqlite(db_engine)  # as the app's engine is
    Base.metadata.create_all(db_engine)
    factory = sessionmaker(bind=db_engine)
    with factory() as db:
        sync_behaviour_detectors(db)
        db.add(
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
        db.commit()
    return factory


@pytest.fixture
def engine(sessions: sessionmaker, monkeypatch: pytest.MonkeyPatch) -> DetectionEngine:
    monkeypatch.setattr("app.services.detector.settings.UFW_ENABLED", False)
    detector = DetectionEngine()
    detector._session_factory = sessions
    detector._local_ips = {"127.0.0.1"}
    detector.response_policy = ResponsePolicy(ResponseSettings(enabled=True))
    with sessions() as db:
        detector.load_signatures(db)
    return detector


def attack(t: float, sport: int) -> list:
    """A SQL injection request on a real connection: an alert, then a block."""
    return handshake(8080, t, sport) + [request(SQLI, t + 0.01, sport=sport)]


def fail_on_call(number: int, create_alert):
    """Wrap create_alert so its nth call fails while writing, as a locked database does."""
    calls = {"count": 0}

    def wrapped(db: Session, **kwargs):
        calls["count"] += 1
        if calls["count"] == number:
            db.add(Alert())  # missing required fields: the flush fails
            db.flush()
        return create_alert(db=db, **kwargs)

    return wrapped


def stored_alerts(sessions: sessionmaker) -> int:
    with sessions() as db:
        return sum(a.packet_count for a in db.query(Alert).all())


class TestBatchWrites:
    def test_a_failing_packet_loses_only_its_own_alert(self, engine, sessions):
        engine.response_policy = ResponsePolicy(ResponseSettings(enabled=False))
        engine.alert_manager.create_alert = fail_on_call(2, engine.alert_manager.create_alert)
        packets = attack(0.0, 45000) + attack(1.0, 45001) + attack(2.0, 45002)

        engine._write_batch(packets)

        assert stored_alerts(sessions) == 2

    def test_a_lost_batch_leaves_neither_block_nor_record(self, engine, sessions, monkeypatch):
        monkeypatch.setattr("app.services.detector.settings.UFW_ENABLED", True)

        def batch_commit_fails():
            db = sessions()
            db.commit = lambda: (_ for _ in ()).throw(OperationalError("", {}, Exception()))
            return db

        engine._session_factory = batch_commit_fails
        with patch("app.services.firewall.block_ip", return_value=True) as block:
            engine._write_batch(attack(0.0, 45000))

        block.assert_not_called()
        with sessions() as db:
            assert db.query(BlockedIP).count() == 0
        assert not engine.is_ip_blocked(ATTACKER)

    def test_a_packet_that_fails_after_deciding_a_block_doesnt_block(
        self, engine, sessions, monkeypatch
    ):
        monkeypatch.setattr("app.services.detector.settings.UFW_ENABLED", True)
        respond = engine._respond

        def respond_then_fail(*args, **kwargs):
            respond(*args, **kwargs)
            raise OperationalError("", {}, Exception())

        engine._respond = respond_then_fail
        with patch("app.services.firewall.block_ip", return_value=True) as block:
            engine._write_batch(attack(0.0, 45000))

        block.assert_not_called()
        with sessions() as db:
            assert db.query(BlockedIP).count() == 0


class TestBlockRecords:
    def test_ufw_is_called_after_the_record_is_committed(self, engine, sessions, monkeypatch):
        monkeypatch.setattr("app.services.detector.settings.UFW_ENABLED", True)
        committed_when_blocked = []

        def block_ip(ip):
            with sessions() as db:
                committed_when_blocked.append(db.query(BlockedIP).count())
            return True

        with patch("app.services.firewall.block_ip", side_effect=block_ip):
            engine._write_batch(attack(0.0, 45000))

        assert committed_when_blocked == [1]
        assert engine.is_ip_blocked(ATTACKER)

    def test_a_block_ufw_refuses_loses_its_record(self, engine, sessions, monkeypatch):
        monkeypatch.setattr("app.services.detector.settings.UFW_ENABLED", True)
        with patch("app.services.firewall.block_ip", return_value=False):
            engine._write_batch(attack(0.0, 45000))

        with sessions() as db:
            assert db.query(BlockedIP).count() == 0
        assert not engine.is_ip_blocked(ATTACKER)
        assert engine.auto_block_failures == 1
