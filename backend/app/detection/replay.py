"""Running recorded traffic (pcap files) through the detection core."""

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from scapy.utils import PcapReader

from app.detection.content import ContentRuleDetector
from app.detection.models import Detection
from app.services.packet_decoder import decode_packet
from app.services.parser import PacketParser


@dataclass
class ReplaySummary:
    """
    Counts from one replay run.

    Attributes:
        packets_read: Every packet in the file
        packets_inspected: IP packets passed to the detector
        detections: Detections produced
    """

    packets_read: int = 0
    packets_inspected: int = 0
    detections: int = 0


def replay_pcap(
    pcap_path: Path,
    detector: ContentRuleDetector,
    on_detection: Callable[[Detection], None],
    parser: Optional[PacketParser] = None,
) -> ReplaySummary:
    """
    Feed every packet in a pcap or pcapng file to the detector, in file order.

    The file is streamed, so large recordings are not loaded into memory.
    Unlike live capture, nothing is dropped: there is no queue to overflow,
    and packets are not filtered by this machine's own addresses or by the
    block list, because neither describes the network that was recorded.

    Args:
        pcap_path: Recording to replay
        detector: Detector to run on each packet
        on_detection: Called with each detection as soon as it is produced
        parser: Packet parser (default: new instance)

    Returns:
        ReplaySummary: Packet and detection counts

    Raises:
        FileNotFoundError: If the file does not exist
        scapy.error.Scapy_Exception: If the file is not a valid capture
    """
    parser = parser or PacketParser()
    summary = ReplaySummary()
    with PcapReader(str(pcap_path)) as reader:
        for packet in reader:
            summary.packets_read += 1
            captured = decode_packet(packet)
            if captured is None:
                continue
            summary.packets_inspected += 1
            for detection in detector.inspect(parser.parse(captured)):
                summary.detections += 1
                on_detection(detection)
    return summary
