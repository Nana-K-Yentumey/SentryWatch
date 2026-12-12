"""Data types produced by the detection core."""

from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from typing import Any, Optional, Protocol

from app.services.parser import ParsedPacket


@dataclass(frozen=True)
class Detection:
    """
    One detector firing on one packet.

    Attributes:
        timestamp: Capture time of the triggering packet (Unix seconds),
            so replayed traffic yields the same times as live capture
        detector: Kind of detector that fired, e.g. "content_rule"
        rule: Name of the rule that matched
        category: Rule category from the rule file, if any
        severity: "low", "medium", "high" or "critical"
        protocol: "TCP", "UDP", "ICMP" or "UNKNOWN"
        src_ip: Source address of the triggering packet
        src_port: Source port, or None for ICMP
        dest_ip: Destination address of the triggering packet
        dest_port: Destination port, or None for ICMP
        evidence: Why the detector fired: which rule conditions matched,
            or the counts a behaviour detector saw
        attck_ids: MITRE ATT&CK technique IDs the detector looks for, if
            it declares them
    """

    timestamp: float
    detector: str
    rule: str
    category: Optional[str]
    severity: str
    protocol: str
    src_ip: str
    src_port: Optional[int]
    dest_ip: str
    dest_port: Optional[int]
    evidence: dict[str, Any] = field(default_factory=dict)
    attck_ids: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable dictionary of all fields."""
        record = asdict(self)
        record["attck_ids"] = list(self.attck_ids)
        return record


class Detector(Protocol):
    """Anything that turns packets, in capture order, into detections."""

    def inspect(self, packet: ParsedPacket) -> list[Detection]: ...


class DetectorSet:
    """Runs several detectors on each packet and combines their detections."""

    def __init__(self, detectors: Sequence[Detector]):
        self._detectors = list(detectors)

    def inspect(self, packet: ParsedPacket) -> list[Detection]:
        """Detections from every detector, in detector order."""
        return [d for detector in self._detectors for d in detector.inspect(packet)]
