"""
Packet decoding shared by live capture and offline replay.

Turns a Scapy packet into a CapturedPacket, so packets read from a pcap
file and packets sniffed from an interface reach the detection pipeline
in exactly the same form.
"""

from dataclasses import dataclass
from typing import Optional

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP
from scapy.packet import Packet, Raw

from app.core.logging import ids_logger


@dataclass
class CapturedPacket:
    """
    Data class representing a captured network packet.

    Stores parsed packet information in a protocol-agnostic format
    for further processing by the detection engine.
    """

    timestamp: float
    protocol: str  # TCP, UDP, ICMP, ARP or UNKNOWN
    source_ip: str
    source_port: Optional[int]
    dest_ip: str
    dest_port: Optional[int]
    payload: bytes
    flags: Optional[str]  # TCP flags
    icmp_type: Optional[int]
    icmp_code: Optional[int]
    raw_packet: bytes  # Original packet for forensics
    arp_op: Optional[int] = None  # 1 request, 2 reply; ARP packets only
    tcp_seq: Optional[int] = None  # TCP sequence number
    tcp_ack: Optional[int] = None  # TCP acknowledgement number


def decode_packet(packet: Packet) -> Optional[CapturedPacket]:
    """
    Decode a Scapy packet into a CapturedPacket.

    The timestamp is the packet's own capture time, not the time it is
    decoded, so replaying a recording reproduces the original timing.
    IPv4 and ARP packets are decoded; for ARP, source_ip and dest_ip are the
    sender's address and the address asked about.

    Args:
        packet: Raw Scapy packet

    Returns:
        CapturedPacket: Decoded packet, or None if it is neither IPv4 nor
        ARP, or cannot be decoded
    """
    try:
        if packet.haslayer(ARP) and not packet.haslayer(IP):
            return _decode_arp(packet)
        if not packet.haslayer(IP):
            return None

        ip_layer = packet[IP]

        # Extract common fields
        timestamp = float(packet.time)
        source_ip = ip_layer.src
        dest_ip = ip_layer.dst

        # Initialize optional fields
        source_port = None
        dest_port = None
        flags = None
        tcp_seq = None
        tcp_ack = None
        icmp_type = None
        icmp_code = None
        protocol = "UNKNOWN"

        # Extract protocol-specific fields
        if packet.haslayer(TCP):
            tcp_layer = packet[TCP]
            protocol = "TCP"
            source_port = tcp_layer.sport
            dest_port = tcp_layer.dport
            flags = str(tcp_layer.flags)
            tcp_seq = tcp_layer.seq
            tcp_ack = tcp_layer.ack

        elif packet.haslayer(UDP):
            udp_layer = packet[UDP]
            protocol = "UDP"
            source_port = udp_layer.sport
            dest_port = udp_layer.dport

        elif packet.haslayer(ICMP):
            icmp_layer = packet[ICMP]
            protocol = "ICMP"
            icmp_type = icmp_layer.type
            icmp_code = icmp_layer.code

        # Extract payload
        payload = bytes(packet[Raw].load) if packet.haslayer(Raw) else b""

        # Get raw packet bytes
        raw_packet = bytes(packet)

        return CapturedPacket(
            timestamp=timestamp,
            protocol=protocol,
            source_ip=source_ip,
            source_port=source_port,
            dest_ip=dest_ip,
            dest_port=dest_port,
            payload=payload,
            flags=flags,
            icmp_type=icmp_type,
            icmp_code=icmp_code,
            raw_packet=raw_packet,
            tcp_seq=tcp_seq,
            tcp_ack=tcp_ack,
        )

    except Exception as e:
        ids_logger.error(f"Error parsing packet: {e}")
        return None


def _decode_arp(packet: Packet) -> CapturedPacket:
    arp = packet[ARP]
    return CapturedPacket(
        timestamp=float(packet.time),
        protocol="ARP",
        source_ip=arp.psrc,
        source_port=None,
        dest_ip=arp.pdst,
        dest_port=None,
        payload=b"",
        flags=None,
        icmp_type=None,
        icmp_code=None,
        raw_packet=bytes(packet),
        arp_op=int(arp.op),
    )
