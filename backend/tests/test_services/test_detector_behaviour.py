"""Tests for behaviour detection in the live DetectionEngine."""

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw
from sqlalchemy.orm import Session

from app.database.init_db import sync_behaviour_detectors
from app.models.alert import Alert
from app.models.signature import Signature
from app.services.detector import DetectionEngine
from app.services.packet_decoder import decode_packet
from tests.test_detection.test_ssh import FAILED_HYDRA_CONNECTION

ATTACKER, SERVER = "172.28.0.10", "172.28.0.20"


def captured(packet, t: float):
    packet.time = t
    return decode_packet(packet)


def syn(dport: int, t: float, src=ATTACKER, dst=SERVER, sport=40000):
    return captured(IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="S"), t)


def handshake(dport: int, t: float, sport: int):
    return [
        syn(dport, t, sport=sport),
        captured(
            IP(src=SERVER, dst=ATTACKER) / TCP(sport=dport, dport=sport, flags="SA", ack=1),
            t + 0.001,
        ),
        captured(
            IP(src=ATTACKER, dst=SERVER) / TCP(sport=sport, dport=dport, flags="A", ack=1),
            t + 0.002,
        ),
    ]


def ssh_guessing(t: float, sport: int) -> list:
    """A hydra connection: a handshake, then six passwords, five refused."""
    data = [
        captured(
            IP(src=ATTACKER, dst=SERVER) / TCP(sport=sport, dport=22, flags="PA") / Raw(payload)
            if from_client
            else IP(src=SERVER, dst=ATTACKER)
            / TCP(sport=22, dport=sport, flags="PA")
            / Raw(payload),
            t + 0.01 + i * 0.5,
        )
        for i, (from_client, payload) in enumerate(FAILED_HYDRA_CONNECTION)
    ]
    return handshake(22, t, sport) + data


def two_hydra_connections() -> list:
    """Ten attempts in all; the tenth is a server reply refusing a password."""
    return sorted(ssh_guessing(0, 51000) + ssh_guessing(0.2, 51001), key=lambda p: p.timestamp)


@pytest.fixture
def engine(db_session: Session) -> DetectionEngine:
    sync_behaviour_detectors(db_session)
    db_session.commit()
    detector = DetectionEngine()
    detector._local_ips = {"127.0.0.1"}
    detector.load_signatures(db_session)
    return detector


def feed(engine: DetectionEngine, db: Session, packets) -> list[Alert]:
    for packet in packets:
        engine.process_packet(packet, db)
    db.flush()
    return db.query(Alert).filter(Alert.detector_kind == "behaviour").all()


class TestBehaviourAlerts:
    def test_port_scan_raises_one_alert_with_evidence(self, engine, db_session):
        alerts = feed(engine, db_session, [syn(port, t=port * 0.1) for port in range(1, 31)])

        assert len(alerts) == 1
        alert = alerts[0]
        assert alert.signature.name == "Port scan"
        assert (alert.source_ip, alert.dest_ip, alert.dest_port) == (ATTACKER, SERVER, None)
        assert alert.attck_ids == ["T1046"]
        assert alert.evidence["distinct_ports"] >= 15

    def test_repeats_while_scanning_fold_into_the_open_alert(self, engine, db_session):
        # 300 ports over 30 s: the detector fires three times.
        alerts = feed(engine, db_session, [syn(port, t=port * 0.1) for port in range(1, 301)])

        assert len(alerts) == 1
        assert alerts[0].packet_count == 3

    def test_host_sweep_alert_names_the_network(self, engine, db_session):
        packets = [
            captured(Ether() / ARP(op=1, psrc=ATTACKER, pdst=f"172.28.0.{h}"), h * 0.05)
            for h in range(100, 112)
        ]

        alerts = feed(engine, db_session, packets)

        assert [a.signature.name for a in alerts] == ["Host sweep"]
        assert alerts[0].dest_ip == "172.28.0.0/24"
        assert alerts[0].protocol == "ARP"

    def test_brute_force_against_this_machine_is_detected(self, engine, db_session):
        # The IDS runs on the attacked server: its replies are local traffic,
        # but they complete the handshakes brute-force detection counts.
        engine._local_ips = {SERVER}
        packets = [p for i in range(10) for p in handshake(22, t=i * 2.0, sport=41000 + i)]

        alerts = feed(engine, db_session, packets)

        assert [a.signature.name for a in alerts] == ["Brute force"]
        assert alerts[0].dest_port == 22
        assert alerts[0].evidence["service"] == "SSH"

    def test_ssh_guessing_inside_connections_against_this_machine_is_detected(
        self, engine, db_session
    ):
        # Failed logins are inferred from the server's replies, which are
        # this machine's own packets when the IDS runs on the server.
        engine._local_ips = {SERVER}

        alerts = feed(engine, db_session, two_hydra_connections())

        assert [a.signature.name for a in alerts] == ["Brute force"]
        assert alerts[0].evidence["attempts"] == 10

    def test_alert_names_the_attacker_when_a_server_reply_completes_it(self, engine, db_session):
        alerts = feed(engine, db_session, two_hydra_connections())

        assert (alerts[0].source_ip, alerts[0].dest_ip) == (ATTACKER, SERVER)

    def test_this_machines_own_scans_raise_no_alert(self, engine, db_session):
        engine._local_ips = {ATTACKER}

        alerts = feed(engine, db_session, [syn(port, t=port * 0.1) for port in range(1, 31)])

        assert alerts == []

    def test_switched_off_detector_raises_no_alert(self, engine, db_session):
        row = db_session.query(Signature).filter(Signature.name == "Port scan").one()
        row.enabled = False
        db_session.commit()
        engine.load_signatures(db_session)

        alerts = feed(engine, db_session, [syn(port, t=port * 0.1) for port in range(1, 31)])

        assert alerts == []

    def test_content_alerts_are_marked_as_content(self, engine, db_session):
        from app.core.enums import ProtocolType, SeverityLevel

        db_session.add(
            Signature(
                name="Anything to 9999",
                protocol=ProtocolType.TCP,
                dest_port="9999",
                severity=SeverityLevel.LOW,
                enabled=True,
            )
        )
        db_session.commit()
        engine.load_signatures(db_session)

        engine.process_packet(syn(9999, t=0), db_session)
        db_session.flush()

        alert = db_session.query(Alert).one()
        assert (alert.detector_kind, alert.attck_ids, alert.evidence) == ("content", None, None)


class TestStatus:
    def test_reports_connection_tracking(self, engine, db_session):
        feed(engine, db_session, [syn(22, t=0)])

        status = engine.get_status()

        assert status["connections_tracked"] == 1
        assert status["connection_evictions"] == 0
