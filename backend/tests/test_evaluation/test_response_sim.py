"""Tests for running the response policy over recorded traffic."""

from scapy.layers.inet import IP, TCP
from scapy.packet import Raw

from app.detection.connections import ConnectionTable
from app.detection.models import Detection
from app.evaluation.response_sim import ResponseSimulation
from app.response.policy import ResponsePolicy, ResponseSettings
from tests.test_detection.conftest import parse

ATTACKER, SERVER = "203.0.113.7", "10.0.0.20"


def det(detector="behaviour", severity="high", src=ATTACKER, **evidence):
    return Detection(
        timestamp=0.0,
        detector=detector,
        rule="R",
        category=None,
        severity=severity,
        protocol="TCP",
        src_ip=src,
        src_port=None,
        dest_ip=SERVER,
        dest_port=22,
        evidence=evidence,
    )


class Fixed:
    def __init__(self, detections):
        self.detections = detections

    def inspect(self, packet):
        return self.detections


def simulate(detections, packet=None, connections=None, protected=frozenset()):
    sim = ResponseSimulation(
        Fixed(detections),
        ResponsePolicy(ResponseSettings(enabled=True), protected_addresses=protected),
        connections,
    )
    sim.inspect(packet or parse(IP(src=ATTACKER, dst=SERVER) / TCP(dport=22), 5.0))
    return sim


class TestResponseSimulation:
    def test_blocks_on_established_behaviour_evidence(self):
        sim = simulate([det(established=True)])

        assert list(sim.blocks) == [ATTACKER]
        assert sim.blocks[ATTACKER].at == 5.0
        assert sim.decisions == {"BLOCK": 1}

    def test_skips_scans(self):
        sim = simulate([det(severity="high", distinct_ports=40)])

        assert sim.blocks == {}
        assert sim.decisions == {"NOT_ESTABLISHED": 1}

    def test_content_match_needs_an_established_connection(self):
        table = ConnectionTable()
        packet = parse(
            IP(src=ATTACKER, dst=SERVER)
            / TCP(sport=4000, dport=8080, flags="PA")
            / Raw(b"GET / HTTP/1.1"),
            5.0,
        )

        sim = simulate([det(detector="content_rule")], packet, connections=table)

        assert sim.decisions == {"NOT_ESTABLISHED": 1}

    def test_content_match_on_an_established_connection_blocks(self):
        table = ConnectionTable()
        for flags, src, dst, sport, dport, ack in (
            ("S", ATTACKER, SERVER, 4000, 8080, 0),
            ("SA", SERVER, ATTACKER, 8080, 4000, 1),
            ("A", ATTACKER, SERVER, 4000, 8080, 1),
        ):
            tcp = TCP(sport=sport, dport=dport, flags=flags, ack=ack)
            table.update(parse(IP(src=src, dst=dst) / tcp, 1.0))
        packet = parse(
            IP(src=ATTACKER, dst=SERVER)
            / TCP(sport=4000, dport=8080, flags="PA")
            / Raw(b"GET / HTTP/1.1"),
            5.0,
        )

        sim = simulate([det(detector="content_rule")], packet, connections=table)

        assert list(sim.blocks) == [ATTACKER]

    def test_protected_hosts_are_never_blocked(self):
        sim = simulate([det(established=True)], protected=frozenset({ATTACKER}))

        assert sim.decisions == {"PROTECTED": 1}

    def test_second_detection_from_a_blocked_source_is_not_a_new_block(self):
        sim = simulate([det(established=True), det(established=True)])

        assert sim.decisions == {"BLOCK": 1, "ALREADY_BLOCKED": 1}
