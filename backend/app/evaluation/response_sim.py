"""
Running the automatic response policy over a recording.

Shows which addresses SentryWatch would block if automatic blocking were
switched on, and why it would skip everything else, using the same policy
as the live engine, timed by packet capture time.
"""

from collections import Counter
from dataclasses import dataclass, field
from typing import Optional

from app.detection.connections import ConnectionTable
from app.detection.models import Detection, Detector
from app.response.policy import Decision, ResponsePolicy, evidence_is_established
from app.services.parser import ParsedPacket


@dataclass(frozen=True)
class SimulatedBlock:
    """
    A block the policy would have made.

    Attributes:
        address: Blocked source
        at: Capture time of the packet that led to the block
        rule: Rule or detector whose detection led to it
    """

    address: str
    at: float
    rule: str


@dataclass
class ResponseSimulation:
    """
    Wraps a detector and applies the response policy to each detection.

    Attributes:
        detector: Detector to run
        policy: Response policy to apply
        connections: Connection table that tells whether a content match
            was on an established connection; without one, content matches
            never count as established
    """

    detector: Detector
    policy: ResponsePolicy
    connections: Optional[ConnectionTable] = None
    blocks: dict[str, SimulatedBlock] = field(default_factory=dict)
    decisions: Counter[str] = field(default_factory=Counter)

    def inspect(self, packet: ParsedPacket) -> list[Detection]:
        detections = self.detector.inspect(packet)
        for detection in detections:
            decision = self.policy.decide(
                detection,
                established=self._established(detection, packet),
                already_blocked=detection.src_ip in self.blocks,
                now=packet.timestamp,
            )
            self.decisions[decision.name] += 1
            if decision is Decision.BLOCK:
                self.blocks[detection.src_ip] = SimulatedBlock(
                    detection.src_ip, packet.timestamp, detection.rule
                )
                self.policy.record_block(packet.timestamp)
        return detections

    def _established(self, detection: Detection, packet: ParsedPacket) -> bool:
        if detection.detector == "behaviour":
            return evidence_is_established(detection)
        if self.connections is None or packet.source_port is None or packet.dest_port is None:
            return False
        connection = self.connections.get(
            (packet.source_ip, packet.source_port, packet.dest_ip, packet.dest_port)
        )
        return bool(connection and connection.was_established)
