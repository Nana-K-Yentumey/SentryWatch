"""Content-rule detection: the existing per-packet signature rules."""

from collections.abc import Sequence
from typing import Optional

from app.detection.models import Detection
from app.models.signature import Signature
from app.services.matcher import SignatureMatcher
from app.services.parser import ParsedPacket

DETECTOR_KIND = "content_rule"


class ContentRuleDetector:
    """
    Checks each packet against signature rules on its own.

    Wraps SignatureMatcher without changing how it matches, so detections
    from replay are exactly what the live engine would alert on.
    """

    def __init__(
        self,
        signatures: Sequence[Signature],
        matcher: Optional[SignatureMatcher] = None,
    ):
        """
        Args:
            signatures: Rules to check; disabled ones are skipped
            matcher: Matcher to use (default: new instance)
        """
        self._signatures = list(signatures)
        self._matcher = matcher or SignatureMatcher()

    def inspect(self, packet: ParsedPacket) -> list[Detection]:
        """
        Return one detection per rule the packet matches, in rule order.

        Args:
            packet: Parsed packet to check

        Returns:
            list: Detections, empty if no rule matched
        """
        matches = self._matcher.match_packet(packet, self._signatures)
        return [
            Detection(
                timestamp=packet.timestamp,
                detector=DETECTOR_KIND,
                rule=str(match.signature.name),
                category=match.signature.category,  # type: ignore[arg-type]
                severity=match.signature.severity.value,
                protocol=packet.protocol,
                src_ip=packet.source_ip,
                src_port=packet.source_port,
                dest_ip=packet.dest_ip,
                dest_port=packet.dest_port,
                evidence=dict(match.match_details or {}),
                attck_ids=tuple(match.signature.attck_ids or ()),
            )
            for match in matches
            if match.signature is not None
        ]
