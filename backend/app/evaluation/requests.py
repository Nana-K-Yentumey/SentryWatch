"""
Counting individual HTTP requests, for per-request detection rates.

An attack episode counts as detected if any of its traffic raises a matching
alert. For web attacks that send many requests, that can hide how many of
them the rules actually recognise, so the evaluation also counts requests.
"""

from dataclasses import dataclass, field

from app.detection.models import Detection, Detector
from app.services.http_request import is_http_request
from app.services.parser import ParsedPacket


@dataclass(frozen=True)
class RequestRecord:
    """
    One HTTP request seen during replay.

    Attributes:
        timestamp: Capture time of the request packet
        src_ip: Who sent it
        techniques: ATT&CK IDs declared by the detections it raised
    """

    timestamp: float
    src_ip: str
    techniques: tuple[str, ...]


@dataclass
class RequestTally:
    """
    Wraps a detector and records every HTTP request packet it inspects,
    with the ATT&CK techniques of any detections that packet raised.
    """

    detector: Detector
    records: list[RequestRecord] = field(default_factory=list)

    def inspect(self, packet: ParsedPacket) -> list[Detection]:
        detections = self.detector.inspect(packet)
        if is_http_request(packet.payload_text):
            techniques = sorted({t for d in detections for t in d.attck_ids})
            self.records.append(
                RequestRecord(packet.timestamp, packet.source_ip, tuple(techniques))
            )
        return detections
