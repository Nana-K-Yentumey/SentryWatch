"""Data types produced by the detection core."""

from dataclasses import asdict, dataclass, field
from typing import Any, Optional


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
        evidence: Which rule conditions matched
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

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable dictionary of all fields."""
        return asdict(self)
