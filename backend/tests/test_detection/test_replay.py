"""Tests for replaying pcap files through the detection core."""

from pathlib import Path

import pytest
from scapy.error import Scapy_Exception
from scapy.layers.inet import ICMP, IP, TCP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from app.detection.content import ContentRuleDetector
from app.detection.models import Detection
from app.detection.replay import replay_pcap
from app.detection.rules import load_enabled_signatures
from tests.test_detection.conftest import parse

ATTACKER, VICTIM = "172.28.0.10", "172.28.0.20"


def recording() -> list:
    """Three IP packets and one ARP request, half a second apart."""
    packets = [
        Ether() / IP(src=ATTACKER, dst=VICTIM) / TCP(sport=40000, dport=8080, flags="PA")
        / Raw(b"GET /files?f=../../etc/passwd HTTP/1.1\r\n"),
        Ether() / ARP(),
        Ether() / IP(src=ATTACKER, dst=VICTIM) / ICMP(type=8),
        Ether() / IP(src=ATTACKER, dst=VICTIM) / TCP(sport=40001, dport=9999, flags="A"),
    ]
    for index, packet in enumerate(packets):
        packet.time = 1700000000 + index * 0.5
    return packets


@pytest.fixture
def detector(repo_rules_dir: Path) -> ContentRuleDetector:
    return ContentRuleDetector(load_enabled_signatures(repo_rules_dir))


@pytest.fixture
def pcap_file(tmp_path: Path) -> Path:
    path = tmp_path / "sample.pcap"
    wrpcap(str(path), recording())
    return path


class TestReplayPcap:
    def test_counts_packets_and_detections(
        self, pcap_file: Path, detector: ContentRuleDetector
    ):
        detections: list[Detection] = []

        summary = replay_pcap(pcap_file, detector, detections.append)

        assert summary.packets_read == 4
        assert summary.packets_inspected == 4
        assert summary.detections == len(detections)

    def test_detections_carry_recorded_timestamps(
        self, pcap_file: Path, detector: ContentRuleDetector
    ):
        detections: list[Detection] = []

        replay_pcap(pcap_file, detector, detections.append)

        traversal = [d for d in detections if d.rule == "Directory Traversal Attempt"]
        assert [d.timestamp for d in traversal] == [1700000000.0]

    def test_matches_inspecting_the_same_packets_directly(
        self, pcap_file: Path, detector: ContentRuleDetector
    ):
        replayed: list[Detection] = []
        replay_pcap(pcap_file, detector, replayed.append)

        direct = [
            detection
            for packet in recording()
            if packet.haslayer(IP)
            for detection in detector.inspect(parse(packet[IP], float(packet.time)))
        ]

        assert [(d.rule, d.timestamp) for d in replayed] == [
            (d.rule, d.timestamp) for d in direct
        ]

    def test_missing_file_raises(self, tmp_path: Path, detector: ContentRuleDetector):
        with pytest.raises(FileNotFoundError):
            replay_pcap(tmp_path / "absent.pcap", detector, lambda d: None)

    def test_non_capture_file_raises(
        self, tmp_path: Path, detector: ContentRuleDetector
    ):
        not_a_capture = tmp_path / "notes.pcap"
        not_a_capture.write_text("hello")

        with pytest.raises(Scapy_Exception):
            replay_pcap(not_a_capture, detector, lambda d: None)
