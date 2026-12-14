"""Tests for the JSON Lines alert log."""

import json
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from app.core.enums import ProtocolType, SeverityLevel
from app.detection.models import Detection
from app.models.signature import KIND_BEHAVIOUR, Signature
from app.services.alert_log import AlertLog
from app.services.alert_manager import AlertManager
from app.services.parser import ParsedPacket


def packet(**overrides) -> ParsedPacket:
    fields = dict(
        timestamp=1000.0,
        protocol="TCP",
        source_ip="172.28.0.10",
        source_port=40000,
        dest_ip="172.28.0.20",
        dest_port=22,
        payload_text=None,
        payload_hex="",
        payload_size=0,
        flags="S",
        icmp_type=None,
        icmp_code=None,
        raw_hex="",
    )
    fields.update(overrides)
    return ParsedPacket(**fields)


@pytest.fixture
def scan_rule(db_session: Session) -> Signature:
    rule = Signature(
        name="Port scan",
        protocol=ProtocolType.TCP,
        severity=SeverityLevel.MEDIUM,
        enabled=True,
        category="reconnaissance",
        kind=KIND_BEHAVIOUR,
    )
    db_session.add(rule)
    db_session.commit()
    return rule


def scan_detection(ports: int) -> Detection:
    return Detection(
        timestamp=1000.0,
        detector="behaviour",
        rule="Port scan",
        category="reconnaissance",
        severity="medium",
        protocol="TCP",
        src_ip="172.28.0.10",
        src_port=None,
        dest_ip="172.28.0.20",
        dest_port=None,
        evidence={"distinct_ports": ports},
        attck_ids=("T1046",),
    )


def lines(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


class TestAlertLog:
    def test_new_alert_is_written_as_an_eve_style_event(self, db_session, scan_rule, tmp_path):
        log_path = tmp_path / "logs" / "alerts.jsonl"
        manager = AlertManager(alert_log=AlertLog(log_path))

        alert = manager.create_alert(db_session, scan_rule, packet(), detection=scan_detection(15))

        (event,) = lines(log_path)
        assert event["event_type"] == "alert"
        assert event["alert_id"] == alert.id
        assert (event["src_ip"], event["dest_ip"], event["proto"]) == (
            "172.28.0.10",
            "172.28.0.20",
            "TCP",
        )
        assert event["alert"] == {
            "signature": "Port scan",
            "signature_id": scan_rule.id,
            "category": "reconnaissance",
            "severity": "medium",
            "detector": "behaviour",
        }
        assert event["attck_ids"] == ["T1046"]
        assert event["evidence"] == {"distinct_ports": 15}
        assert event["timestamp"].endswith("+00:00")

    def test_repeats_folded_into_an_alert_are_not_written_again(
        self, db_session, scan_rule, tmp_path
    ):
        log_path = tmp_path / "alerts.jsonl"
        manager = AlertManager(alert_log=AlertLog(log_path))

        manager.create_alert(db_session, scan_rule, packet(), detection=scan_detection(15))
        alert = manager.create_alert(db_session, scan_rule, packet(), detection=scan_detection(40))

        assert len(lines(log_path)) == 1
        assert alert.packet_count == 2
        assert alert.evidence == {"distinct_ports": 40}

    def test_content_alerts_have_empty_attck_and_evidence(self, db_session, tmp_path):
        rule = Signature(
            name="Telnet", protocol=ProtocolType.TCP, severity=SeverityLevel.LOW, enabled=True
        )
        db_session.add(rule)
        db_session.commit()
        log_path = tmp_path / "alerts.jsonl"

        AlertManager(alert_log=AlertLog(log_path)).create_alert(db_session, rule, packet())

        (event,) = lines(log_path)
        assert event["alert"]["detector"] == "content"
        assert (event["attck_ids"], event["evidence"]) == ([], {})

    def test_failed_write_is_counted_not_raised(self, db_session, scan_rule, tmp_path):
        log = AlertLog(tmp_path)  # a directory: opening it for append fails
        manager = AlertManager(alert_log=log)

        alert = manager.create_alert(db_session, scan_rule, packet(), detection=scan_detection(15))

        assert alert.id is not None
        assert log.failures == 1

    def test_no_log_means_nothing_is_written(self, db_session, scan_rule, tmp_path):
        AlertManager().create_alert(db_session, scan_rule, packet(), detection=scan_detection(15))

        assert list(tmp_path.iterdir()) == []


class TestContentAlertTechniques:
    def test_content_alert_stores_the_rules_attck_ids(self, db_session, tmp_path):
        rule = Signature(
            name="Traversal",
            protocol=ProtocolType.TCP,
            severity=SeverityLevel.HIGH,
            enabled=True,
            attck_ids=["T1190"],
        )
        db_session.add(rule)
        db_session.commit()

        alert = AlertManager().create_alert(db_session, rule, packet())

        assert alert.attck_ids == ["T1190"]
