"""Tests for replaying each attack alone alongside the full replay."""

from scapy.layers.inet import IP, TCP

from app.detection.models import Detection
from app.evaluation.isolation import EpisodeIsolation
from app.evaluation.recording import Episode
from tests.test_detection.conftest import parse

ATTACKER, VICTIM = "10.0.0.10", "10.0.0.20"


class CountingDetector:
    """Detects every third packet it sees, so it needs history to fire."""

    def __init__(self):
        self.seen = 0

    def inspect(self, packet):
        self.seen += 1
        if self.seen % 3:
            return []
        return [
            Detection(
                timestamp=packet.timestamp,
                detector="test",
                rule="Every third",
                category="test",
                severity="low",
                protocol="TCP",
                src_ip=packet.source_ip,
                src_port=None,
                dest_ip=packet.dest_ip,
                dest_port=None,
            )
        ]


def packet(t: float):
    return parse(IP(src=ATTACKER, dst=VICTIM) / TCP(dport=22, flags="S"), t)


def run(times, episodes):
    full = CountingDetector()
    isolation = EpisodeIsolation(full, episodes, CountingDetector)
    returned = [d for t in times for d in isolation.inspect(packet(t))]
    return full, isolation, returned


class TestEpisodeIsolation:
    def test_full_replay_sees_every_packet(self):
        full, _, returned = run([0, 1, 2, 50, 51, 52], [Episode(1, "a", (), ATTACKER, 50, 60)])

        assert full.seen == 6
        assert [d.timestamp for d in returned] == [2, 52]

    def test_each_attack_gets_only_packets_in_its_window(self):
        # Two packets from before the attack would let the full replay fire
        # on the attack's first packet; alone, it needs three of its own.
        _, isolation, _ = run([0, 1, 50, 51, 52], [Episode(1, "a", (), ATTACKER, 50, 60)])

        assert [d.timestamp for d in isolation.alone[1]] == [52]

    def test_window_includes_the_grace_periods(self):
        _, isolation, _ = run([49, 49.5, 64], [Episode(1, "a", (), ATTACKER, 50, 60)])

        assert [d.timestamp for d in isolation.alone[1]] == [64]

    def test_attacks_have_separate_engines(self):
        episodes = [Episode(1, "a", (), ATTACKER, 10, 12), Episode(2, "b", (), ATTACKER, 30, 32)]

        _, isolation, _ = run([10, 11, 30, 31], episodes)

        assert isolation.alone == {1: [], 2: []}

    def test_attack_with_no_packets_has_no_detections(self):
        _, isolation, _ = run([0, 1, 2], [Episode(1, "a", (), ATTACKER, 50, 60)])

        assert isolation.alone == {1: []}

    def test_time_spent_alone_is_counted(self):
        _, isolation, _ = run([50, 51], [Episode(1, "a", (), ATTACKER, 50, 60)])

        assert isolation.seconds_alone > 0
