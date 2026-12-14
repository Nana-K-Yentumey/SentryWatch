"""Tests for ContentRuleDetector, the wrapper around the signature matcher."""

from pathlib import Path

import pytest
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.packet import Raw

from app.detection.content import ContentRuleDetector
from app.detection.rules import load_enabled_signatures
from app.services.matcher import SignatureMatcher
from tests.test_detection.conftest import parse

ATTACKER, VICTIM = "172.28.0.10", "172.28.0.20"

# A spread of packets that exercise ports, flags, protocols and payload rules.
SAMPLE_PACKETS = [
    IP(src=ATTACKER, dst=VICTIM) / TCP(sport=40000, dport=22, flags="S"),
    IP(src=ATTACKER, dst=VICTIM) / TCP(sport=40000, dport=80, flags="SA"),
    IP(src=ATTACKER, dst=VICTIM) / ICMP(type=8),
    IP(src=ATTACKER, dst=VICTIM) / UDP(sport=5353, dport=53),
    IP(src=ATTACKER, dst=VICTIM)
    / TCP(sport=40001, dport=80, flags="PA")
    / Raw(b"GET /?id=1' OR '1'='1 HTTP/1.1\r\n"),
    IP(src=ATTACKER, dst=VICTIM)
    / TCP(sport=40002, dport=80, flags="PA")
    / Raw(b"GET /../../etc/passwd HTTP/1.1\r\n"),
    IP(src=ATTACKER, dst=VICTIM)
    / TCP(sport=40003, dport=8080, flags="PA")
    / Raw(b"GET /menu?q=select+from+the+menu HTTP/1.1\r\n"),
    IP(src=ATTACKER, dst=VICTIM)
    / TCP(sport=40004, dport=443, flags="PA")
    / Raw(b"\x16\x03\x01\x02\x00\x01"),
]


@pytest.fixture
def repo_detector(repo_rules_dir: Path) -> ContentRuleDetector:
    return ContentRuleDetector(load_enabled_signatures(repo_rules_dir))


class TestContentRuleDetector:
    @pytest.mark.parametrize("packet", SAMPLE_PACKETS, ids=lambda p: p.summary())
    def test_matches_exactly_what_the_matcher_matches(
        self, packet, repo_rules_dir: Path, repo_detector: ContentRuleDetector
    ):
        parsed = parse(packet)
        signatures = load_enabled_signatures(repo_rules_dir)

        expected = [m.signature.name for m in SignatureMatcher().match_packet(parsed, signatures)]
        actual = [d.rule for d in repo_detector.inspect(parsed)]

        assert actual == expected

    def test_detection_describes_the_packet_and_rule(self, repo_detector: ContentRuleDetector):
        parsed = parse(
            IP(src=ATTACKER, dst=VICTIM)
            / TCP(sport=40000, dport=8080, flags="PA")
            / Raw(b"GET /files?f=../../etc/passwd HTTP/1.1\r\n"),
            timestamp=1234.5,
        )

        detection = next(
            d for d in repo_detector.inspect(parsed) if d.rule == "Directory Traversal Attempt"
        )

        assert detection.timestamp == 1234.5
        assert detection.detector == "content_rule"
        assert detection.severity == "high"
        assert detection.category == "web-attack"
        assert (detection.src_ip, detection.src_port) == (ATTACKER, 40000)
        assert (detection.dest_ip, detection.dest_port) == (VICTIM, 8080)
        assert detection.evidence["dest_port"] is True

    def test_no_rules_means_no_detections(self):
        parsed = parse(IP(src=ATTACKER, dst=VICTIM) / TCP(dport=22, flags="S"))

        assert ContentRuleDetector([]).inspect(parsed) == []

    def test_detection_serialises_to_plain_types(self, repo_detector: ContentRuleDetector):
        parsed = parse(
            IP(src=ATTACKER, dst=VICTIM)
            / TCP(sport=40000, dport=8080, flags="PA")
            / Raw(b"GET /files?f=../../etc/passwd HTTP/1.1\r\n")
        )

        record = repo_detector.inspect(parsed)[0].to_dict()

        assert record["rule"] == "Directory Traversal Attempt"
        assert record["dest_port"] == 8080
        assert record["attck_ids"] == ["T1190"]
        assert isinstance(record["evidence"], dict)


class TestDetectorSet:
    def test_combines_detections_in_detector_order(self, repo_detector):
        from app.detection import BehaviourDetector, DetectorSet

        combined = DetectorSet([repo_detector, BehaviourDetector()])
        packet = parse(IP(src=ATTACKER, dst=VICTIM) / ICMP(type=8))

        rules = [d.rule for d in combined.inspect(packet)]

        assert rules == [d.rule for d in repo_detector.inspect(packet)]


class TestDeclaredTechniques:
    def test_detection_carries_the_rules_attck_ids(self, repo_detector):
        packet = parse(
            IP(src=ATTACKER, dst=VICTIM)
            / TCP(sport=40000, dport=8080, flags="PA")
            / Raw(b"GET /x?f=../../etc/passwd HTTP/1.1\r\n")
        )

        traversal = next(
            d for d in repo_detector.inspect(packet) if d.rule == "Directory Traversal Attempt"
        )

        assert traversal.attck_ids == ("T1190",)
