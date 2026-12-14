"""
The automatic response policy, as set out in docs/RESPONSE.md.

A detection leads to a block only if the evidence can't come from a spoofed
address, it is serious enough, its source isn't protected or already
blocked, and the block limit hasn't been reached. The policy decides; it
doesn't block. The caller applies the decision and reports blocks it made,
so the same policy runs in the live engine and over recorded traffic.
"""

import ipaddress
from collections import deque
from dataclasses import dataclass, field
from enum import Enum

from app.detection.models import Detection

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
RATE_WINDOW_SECONDS = 60.0


class Decision(Enum):
    BLOCK = "block"
    DISABLED = "skipped: automatic blocking is off"
    BELOW_SEVERITY = "skipped: below the minimum severity"
    NOT_ESTABLISHED = "skipped: evidence could come from a spoofed address"
    PROTECTED = "skipped: protected address"
    ALREADY_BLOCKED = "skipped: already blocked"
    RATE_LIMITED = "skipped: block limit reached"


@dataclass(frozen=True)
class ResponseSettings:
    """
    Attributes:
        enabled: Whether automatic blocking is on at all
        min_severity: Lowest severity that may lead to a block
        allowlist: Networks never blocked (CIDR strings)
        max_per_minute: Most blocks in any 60 seconds
        ttl_seconds: How long an automatic block lasts
    """

    enabled: bool = False
    min_severity: str = "high"
    allowlist: tuple[str, ...] = ("127.0.0.0/8", "::1/128")
    max_per_minute: int = 10
    ttl_seconds: float = 3600.0

    def __post_init__(self) -> None:
        if self.min_severity not in SEVERITY_ORDER:
            raise ValueError(f"unknown severity {self.min_severity!r}")
        for network in self.allowlist:
            ipaddress.ip_network(network, strict=False)  # raises if malformed
        if self.max_per_minute < 0:
            raise ValueError("max_per_minute can't be negative")


@dataclass
class ResponsePolicy:
    """
    Decides block or skip for each detection.

    Attributes:
        settings: Thresholds and switches
        protected_addresses: Addresses never blocked in addition to the
            allowlist, such as the sensor's own and its gateway
    """

    settings: ResponseSettings
    protected_addresses: frozenset[str] = frozenset()
    _networks: list = field(init=False, repr=False)
    _recent_blocks: deque = field(init=False, repr=False, default_factory=deque)

    def __post_init__(self) -> None:
        self._networks = [ipaddress.ip_network(n, strict=False) for n in self.settings.allowlist]

    def decide(
        self,
        detection: Detection,
        established: bool,
        already_blocked: bool,
        now: float,
    ) -> Decision:
        """
        Decide whether a detection's source should be blocked.

        Args:
            detection: The detection
            established: Whether its evidence came from an established TCP
                connection, which a spoofed address can't complete
            already_blocked: Whether its source is blocked already
            now: Current time in seconds, for the block limit

        Returns:
            Decision: BLOCK, or the first rule that stopped the block
        """
        if not self.settings.enabled:
            return Decision.DISABLED
        if SEVERITY_ORDER.get(detection.severity, -1) < SEVERITY_ORDER[self.settings.min_severity]:
            return Decision.BELOW_SEVERITY
        if not established:
            return Decision.NOT_ESTABLISHED
        if self.is_protected(detection.src_ip):
            return Decision.PROTECTED
        if already_blocked:
            return Decision.ALREADY_BLOCKED
        self._forget_blocks_before(now - RATE_WINDOW_SECONDS)
        if len(self._recent_blocks) >= self.settings.max_per_minute:
            return Decision.RATE_LIMITED
        return Decision.BLOCK

    def record_block(self, now: float) -> None:
        """Count a block the caller made, towards the per-minute limit."""
        self._recent_blocks.append(now)

    def is_protected(self, address: str) -> bool:
        """Whether an address must never be blocked."""
        if address in self.protected_addresses:
            return True
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return True  # not a single address (e.g. a network): never block it
        return any(ip in network for network in self._networks)

    def _forget_blocks_before(self, cutoff: float) -> None:
        while self._recent_blocks and self._recent_blocks[0] < cutoff:
            self._recent_blocks.popleft()


def evidence_is_established(detection: Detection) -> bool:
    """Whether a behaviour detection says it rests on established connections."""
    return bool(detection.evidence.get("established"))

