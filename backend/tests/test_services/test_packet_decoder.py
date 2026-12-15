"""Tests for decode_packet, shared by live capture and offline replay."""

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw

from app.services.packet_decoder import decode_packet


def with_time(packet, timestamp: float = 1700000000.5):
    packet.time = timestamp
    return packet


class TestDecodePacket:
    def test_tcp_packet_fields(self):
        packet = with_time(
            IP(src="10.0.0.5", dst="10.0.0.9")
            / TCP(sport=40000, dport=80, flags="PA")
            / Raw(b"GET / HTTP/1.1\r\n")
        )

        decoded = decode_packet(packet)

        assert decoded is not None
        assert decoded.protocol == "TCP"
        assert (decoded.source_ip, decoded.source_port) == ("10.0.0.5", 40000)
        assert (decoded.dest_ip, decoded.dest_port) == ("10.0.0.9", 80)
        assert decoded.flags == "PA"
        assert decoded.payload == b"GET / HTTP/1.1\r\n"
        assert decoded.raw_packet == bytes(packet)

    def test_tcp_sequence_numbers_are_decoded(self):
        packet = with_time(
            IP(src="10.0.0.5", dst="10.0.0.9")
            / TCP(sport=40000, dport=22, flags="A", seq=1001, ack=5001)
        )

        decoded = decode_packet(packet)

        assert (decoded.tcp_seq, decoded.tcp_ack) == (1001, 5001)

    def test_non_tcp_packets_have_no_sequence_numbers(self):
        decoded = decode_packet(with_time(IP(src="10.0.0.5", dst="10.0.0.9") / UDP()))

        assert (decoded.tcp_seq, decoded.tcp_ack) == (None, None)

    def test_timestamp_is_packet_capture_time(self):
        packet = with_time(IP() / TCP(), timestamp=1234.25)

        decoded = decode_packet(packet)

        assert decoded is not None
        assert decoded.timestamp == 1234.25

    def test_udp_packet_has_ports_and_no_flags(self):
        packet = with_time(IP(src="10.0.0.5", dst="10.0.0.53") / UDP(sport=5353, dport=53))

        decoded = decode_packet(packet)

        assert decoded is not None
        assert decoded.protocol == "UDP"
        assert (decoded.source_port, decoded.dest_port) == (5353, 53)
        assert decoded.flags is None

    def test_icmp_packet_has_type_and_code(self):
        packet = with_time(IP(src="10.0.0.5", dst="10.0.0.9") / ICMP(type=8, code=0))

        decoded = decode_packet(packet)

        assert decoded is not None
        assert decoded.protocol == "ICMP"
        assert (decoded.icmp_type, decoded.icmp_code) == (8, 0)
        assert decoded.source_port is None
        assert decoded.payload == b""

    def test_arp_request_is_decoded(self):
        packet = with_time(Ether() / ARP(op=1, psrc="172.28.0.10", pdst="172.28.0.77"))

        decoded = decode_packet(packet)

        assert decoded is not None
        assert decoded.protocol == "ARP"
        assert (decoded.source_ip, decoded.dest_ip) == ("172.28.0.10", "172.28.0.77")
        assert decoded.arp_op == 1
        assert (decoded.source_port, decoded.dest_port, decoded.flags) == (None, None, None)
        assert decoded.payload == b""

    def test_arp_reply_keeps_its_operation(self):
        packet = with_time(Ether() / ARP(op=2, psrc="172.28.0.20", pdst="172.28.0.10"))

        assert decode_packet(packet).arp_op == 2

    def test_ip_packets_have_no_arp_operation(self):
        assert decode_packet(with_time(IP() / TCP())).arp_op is None

    def test_other_non_ip_packets_are_ignored(self):
        packet = with_time(Ether(type=0x88CC) / Raw(b"lldp"))

        assert decode_packet(packet) is None
