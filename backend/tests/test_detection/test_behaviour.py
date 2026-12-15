"""Tests for the behaviour detectors and their bounded windows."""

import pytest
from scapy.layers.inet import ICMP, IP, TCP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw

from app.detection.behaviour import (
    BehaviourDetector,
    BruteForceConfig,
    HostSweepConfig,
    PortScanConfig,
)
from app.detection.windows import Cooldown, SlidingDistinct
from tests.test_detection.conftest import parse
from tests.test_detection.test_ssh import (
    FAILED_HYDRA_CONNECTION,
    ONE_PASSWORD_CONNECTION,
    SUCCESSFUL_LOGIN,
)

ATTACKER, VICTIM = "172.28.0.10", "172.28.0.20"


def syn(dport: int, t: float, src=ATTACKER, dst=VICTIM, sport: int = 40000):
    return parse(IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="S"), t)


def handshake(dport: int, t: float, sport: int, src=ATTACKER, dst=VICTIM):
    """The three packets of a completed handshake."""
    return [
        syn(dport, t, src, dst, sport),
        parse(IP(src=dst, dst=src) / TCP(sport=dport, dport=sport, flags="SA", ack=1), t + 0.001),
        parse(IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="A", ack=1), t + 0.002),
    ]


def ping(dst: str, t: float, src=ATTACKER):
    return parse(IP(src=src, dst=dst) / ICMP(type=8), t)


def arp(target: str, t: float, src=ATTACKER, op: int = 1):
    return parse(Ether() / ARP(op=op, psrc=src, pdst=target), t)


def run(detector: BehaviourDetector, packets) -> list:
    return [d for packet in packets for d in detector.inspect(packet)]


class TestSlidingDistinct:
    def test_counts_distinct_items_in_window(self):
        window = SlidingDistinct(window_seconds=10)

        window.add("k", 0, "a")
        window.add("k", 1, "a")
        assert window.add("k", 2, "b") == 2

    def test_items_older_than_window_drop_out(self):
        window = SlidingDistinct(window_seconds=10)
        window.add("k", 0, "a")

        assert window.add("k", 10.5, "b") == 1
        assert window.items("k", 10.5) == {"b"}

    def test_window_edge_is_inclusive(self):
        window = SlidingDistinct(window_seconds=10)
        window.add("k", 0, "a")

        assert window.add("k", 10, "b") == 2

    def test_repeating_an_item_keeps_one_entry(self):
        # A flood of pings to the same host must not grow memory per packet.
        window = SlidingDistinct(window_seconds=10)
        for i in range(10_000):
            window.add("k", i * 0.0001, "the same host")

        assert window.tracked_entries("k") == 1

    def test_a_repeated_item_stays_until_its_last_sighting_expires(self):
        window = SlidingDistinct(window_seconds=10)
        window.add("k", 0, "a")
        window.add("k", 8, "a")

        assert window.items("k", 15) == {"a"}
        assert window.items("k", 18.5) == set()

    def test_key_limit_evicts_least_recently_used(self):
        window = SlidingDistinct(window_seconds=10, max_keys=2)
        window.add("a", 0, 1)
        window.add("b", 0, 1)
        window.add("a", 1, 2)

        window.add("c", 2, 1)

        assert window.evictions == 1
        assert window.items("b", 2) == set()
        assert window.items("a", 2) == {1, 2}


class TestCooldown:
    def test_blocks_until_period_has_passed(self):
        cooldown = Cooldown(seconds=300)
        cooldown.start("k", 100)

        assert not cooldown.ready("k", 399)
        assert cooldown.ready("k", 400)

    def test_unknown_key_is_ready(self):
        assert Cooldown(seconds=300).ready("k", 0)


class TestPortScan:
    def test_fires_at_threshold_of_distinct_ports(self):
        detector = BehaviourDetector()

        detections = run(detector, [syn(port, t=port * 0.1) for port in range(1, 16)])

        assert [d.rule for d in detections] == ["Port scan"]
        scan = detections[0]
        assert (scan.src_ip, scan.dest_ip) == (ATTACKER, VICTIM)
        assert scan.attck_ids == ("T1046",)
        assert scan.evidence["distinct_ports"] == 15
        assert scan.evidence["established_share"] == 0
        assert scan.evidence["sample_ports"] == list(range(1, 11))

    def test_one_port_below_threshold_stays_quiet(self):
        detector = BehaviourDetector()

        assert run(detector, [syn(port, t=port * 0.1) for port in range(1, 15)]) == []

    def test_same_port_repeated_is_not_a_scan(self):
        detector = BehaviourDetector()

        packets = [syn(22, t=i * 0.1, sport=40000 + i) for i in range(50)]

        assert run(detector, packets) == []

    def test_ports_spread_beyond_window_are_missed(self):
        detector = BehaviourDetector()

        # 20 ports, one every 3 s: never 15 within 10 s (a documented miss).
        assert run(detector, [syn(port, t=port * 3.0) for port in range(1, 21)]) == []

    def test_mostly_established_connections_are_not_a_scan(self):
        detector = BehaviourDetector()
        packets = [
            p for port in range(1, 16) for p in handshake(port, t=port * 0.1, sport=50000 + port)
        ]

        assert run(detector, packets) == []

    def test_repeats_at_most_once_per_window_while_scanning(self):
        detector = BehaviourDetector()
        # 300 ports over 30 s: one detection, then one repeat per 10 s.
        packets = [syn(port, t=port * 0.1) for port in range(1, 301)]

        detections = run(detector, packets)

        assert [round(d.timestamp, 1) for d in detections] == [1.5, 11.5, 21.5]

    def test_second_scan_soon_after_the_first_is_reported(self):
        detector = BehaviourDetector()
        first = [syn(port, t=port * 0.002) for port in range(1, 201)]
        # A new scan run uses a new source port.
        second = [syn(port, t=15 + port * 0.01, sport=50000) for port in range(1, 101)]

        detections = run(detector, first + second)

        assert [round(d.timestamp, 2) for d in detections] == [0.03, 15.15]

    def test_threshold_is_configurable(self):
        detector = BehaviourDetector(port_scan=PortScanConfig(min_ports=3))

        assert len(run(detector, [syn(port, t=port * 0.1) for port in (1, 2, 3)])) == 1


class TestHostSweep:
    def test_fires_at_ten_hosts_in_one_network(self):
        detector = BehaviourDetector()

        detections = run(detector, [ping(f"172.28.0.{h}", t=h * 0.1) for h in range(1, 11)])

        assert [d.rule for d in detections] == ["Host sweep"]
        sweep = detections[0]
        assert sweep.dest_ip == "172.28.0.0/24"
        assert sweep.attck_ids == ("T1018",)
        assert sweep.evidence["distinct_hosts"] == 10
        assert sweep.evidence["sample_hosts"][:2] == ["172.28.0.1", "172.28.0.2"]

    def test_nine_hosts_stay_quiet(self):
        detector = BehaviourDetector()

        assert run(detector, [ping(f"172.28.0.{h}", t=h * 0.1) for h in range(1, 10)]) == []

    def test_admin_pinging_a_few_hosts_repeatedly_stays_quiet(self):
        detector = BehaviourDetector()
        packets = [
            ping(host, t=minute * 60 + i)
            for minute in range(10)
            for i, host in enumerate(("172.28.0.20", "172.28.0.40", "172.28.0.10"))
        ]

        assert run(detector, packets) == []

    def test_hosts_across_networks_are_not_one_sweep(self):
        detector = BehaviourDetector()

        packets = [ping(f"10.{n}.0.1", t=n * 0.1) for n in range(1, 21)]

        assert run(detector, packets) == []

    def test_tcp_syn_probes_count_too(self):
        detector = BehaviourDetector(port_scan=PortScanConfig(min_ports=1000))
        packets = [syn(80, t=h * 0.1, dst=f"172.28.0.{h}") for h in range(1, 11)]

        assert [d.rule for d in run(detector, packets)] == ["Host sweep"]

    def test_echo_replies_are_not_probes(self):
        detector = BehaviourDetector()
        packets = [
            parse(IP(src=f"172.28.0.{h}", dst=ATTACKER) / ICMP(type=0), h * 0.1)
            for h in range(1, 21)
        ]

        assert run(detector, packets) == []

    def test_threshold_is_configurable(self):
        detector = BehaviourDetector(host_sweep=HostSweepConfig(min_hosts=2))

        assert len(run(detector, [ping("172.28.0.1", 0), ping("172.28.0.2", 1)])) == 1


class TestBruteForce:
    def logins(self, count: int, spacing: float, port: int = 22):
        return [p for i in range(count) for p in handshake(port, t=i * spacing, sport=41000 + i)]

    def test_fires_at_ten_connections_in_a_minute(self):
        detector = BehaviourDetector()

        detections = run(detector, self.logins(10, spacing=3))

        assert [d.rule for d in detections] == ["Brute force"]
        attack = detections[0]
        assert (attack.src_ip, attack.dest_ip, attack.dest_port) == (ATTACKER, VICTIM, 22)
        assert attack.severity == "high"
        assert attack.attck_ids == ("T1110.001",)
        assert attack.evidence == {
            "attempts": 10,
            "connections": 10,
            "service": "SSH",
            "window_s": 60.0,
            "established": True,
        }

    def test_nine_connections_stay_quiet(self):
        assert run(BehaviourDetector(), self.logins(9, spacing=3)) == []

    def test_spaced_out_logins_stay_quiet(self):
        assert run(BehaviourDetector(), self.logins(30, spacing=60)) == []

    def test_connection_attempts_without_handshake_never_count(self):
        # Bare SYNs are all a spoofed source can produce.
        detector = BehaviourDetector(port_scan=PortScanConfig(min_ports=1000))
        packets = [syn(22, t=i * 0.5, sport=42000 + i) for i in range(50)]

        assert run(detector, packets) == []

    @pytest.mark.parametrize("port,service", [(21, "FTP"), (23, "Telnet"), (3389, "RDP")])
    def test_other_login_services(self, port: int, service: str):
        detections = run(BehaviourDetector(), self.logins(10, spacing=1, port=port))

        assert detections[0].evidence["service"] == service

    def test_web_port_is_not_a_login_service(self):
        assert run(BehaviourDetector(), self.logins(30, spacing=1, port=8080)) == []

    def test_threshold_is_configurable(self):
        detector = BehaviourDetector(brute_force=BruteForceConfig(min_attempts=2))

        assert len(run(detector, self.logins(2, spacing=1))) == 1


def ssh_connection(sport: int, t: float, packets, dport: int = 22) -> list:
    """A completed handshake, then data packets 0.5 s apart."""
    data = [
        parse(
            IP(src=ATTACKER, dst=VICTIM) / TCP(sport=sport, dport=dport, flags="PA") / Raw(payload)
            if from_client
            else IP(src=VICTIM, dst=ATTACKER)
            / TCP(sport=dport, dport=sport, flags="PA")
            / Raw(payload),
            t + 0.01 + i * 0.5,
        )
        for i, (from_client, payload) in enumerate(packets)
    ]
    return handshake(dport, t, sport) + data


class TestBruteForceOverSsh:
    def test_several_passwords_per_connection_add_up(self):
        # Two hydra connections with five failed passwords each. The first
        # failure on each is the attempt the connection already counts, so
        # the last failure is the tenth attempt.
        packets = sorted(
            ssh_connection(51000, 0, FAILED_HYDRA_CONNECTION)
            + ssh_connection(51001, 0.2, FAILED_HYDRA_CONNECTION),
            key=lambda p: p.timestamp,
        )

        detections = run(BehaviourDetector(), packets)

        assert [d.rule for d in detections] == ["Brute force"]
        assert detections[0].evidence["attempts"] == 10
        assert detections[0].evidence["connections"] == 2

    def test_one_password_per_connection_counts_once(self):
        packets = [
            p for i in range(9) for p in ssh_connection(55000 + i, i * 5, ONE_PASSWORD_CONNECTION)
        ]

        assert run(BehaviourDetector(), packets) == []

    def test_ten_one_password_connections_are_detected(self):
        packets = [
            p for i in range(10) for p in ssh_connection(56000 + i, i * 5, ONE_PASSWORD_CONNECTION)
        ]

        detections = run(BehaviourDetector(), packets)

        assert detections[0].evidence["attempts"] == 10
        assert detections[0].evidence["connections"] == 10

    def test_successful_logins_count_once_each(self):
        packets = [p for i in range(9) for p in ssh_connection(52000 + i, i * 5, SUCCESSFUL_LOGIN)]

        assert run(BehaviourDetector(), packets) == []

    def test_failures_are_inferred_only_on_the_ssh_port(self):
        packets = [
            p
            for i in range(2)
            for p in ssh_connection(53000 + i, i * 20, FAILED_HYDRA_CONNECTION, dport=21)
        ]

        assert run(BehaviourDetector(), packets) == []

    def test_data_without_a_handshake_is_ignored(self):
        packets = ssh_connection(54000, 0, FAILED_HYDRA_CONNECTION)[3:] * 3

        assert run(BehaviourDetector(), packets) == []


class TestCombined:
    def test_detection_serialises_attck_ids_as_a_list(self):
        detections = run(BehaviourDetector(), [syn(p, t=p * 0.1) for p in range(1, 16)])

        assert detections[0].to_dict()["attck_ids"] == ["T1046"]

    def test_exposes_connection_table_statistics(self):
        detector = BehaviourDetector()
        run(detector, [syn(22, t=0)])

        assert len(detector.connections) == 1
        assert detector.connections.evictions == 0


class TestHostSweepOverArp:
    def test_arp_requests_for_ten_addresses_are_a_sweep(self):
        detections = run(
            BehaviourDetector(), [arp(f"172.28.0.{h}", t=h * 0.05) for h in range(21, 31)]
        )

        assert [d.rule for d in detections] == ["Host sweep"]
        assert detections[0].protocol == "ARP"
        assert detections[0].dest_ip == "172.28.0.0/24"
        assert detections[0].evidence["distinct_hosts"] == 10

    def test_nine_addresses_stay_quiet(self):
        packets = [arp(f"172.28.0.{h}", t=h * 0.05) for h in range(21, 30)]

        assert run(BehaviourDetector(), packets) == []

    def test_arp_and_pings_to_the_same_hosts_count_once(self):
        packets = [
            p
            for h in range(1, 6)
            for p in (arp(f"172.28.0.{h}", h * 0.1), ping(f"172.28.0.{h}", h * 0.1 + 0.01))
        ]

        assert run(BehaviourDetector(), packets) == []

    def test_mixed_arp_and_pings_add_up(self):
        packets = [arp(f"172.28.0.{h}", h * 0.1) for h in range(1, 6)]
        packets += [ping(f"172.28.0.{h}", 1 + h * 0.1) for h in range(6, 11)]

        assert [d.rule for d in run(BehaviourDetector(), packets)] == ["Host sweep"]

    def test_replies_are_not_probes(self):
        packets = [arp(ATTACKER, t=h * 0.05, src=f"172.28.0.{h}", op=2) for h in range(1, 21)]

        assert run(BehaviourDetector(), packets) == []

    def test_arp_probes_from_unconfigured_hosts_are_ignored(self):
        packets = [arp(f"172.28.0.{h}", t=h * 0.05, src="0.0.0.0") for h in range(1, 21)]

        assert run(BehaviourDetector(), packets) == []

    def test_gratuitous_arp_is_ignored(self):
        packets = [arp(f"172.28.0.{h}", t=h * 0.05, src=f"172.28.0.{h}") for h in range(1, 21)]

        assert run(BehaviourDetector(), packets) == []
