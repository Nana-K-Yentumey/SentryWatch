"""
Behaviour detectors: scans, sweeps and brute force as patterns over time.

Each detector keeps a little bounded state per source and fires when the
behaviour crosses a threshold within a time window. While the behaviour
continues it fires again at most once per repeat period, so the engine can
keep one alert per incident up to date instead of going silent. Thresholds
and their reasoning are documented in docs/DETECTIONS.md.
"""

import ipaddress
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from typing import Any, Optional

from app.detection.connections import ConnectionEvent, ConnectionTable, EventKind
from app.detection.models import Detection
from app.detection.windows import Cooldown, SlidingDistinct
from app.services.parser import ParsedPacket

DETECTOR_KIND = "behaviour"
ICMP_ECHO_REQUEST = 8
ARP_REQUEST = 1
UNSPECIFIED_ADDRESS = "0.0.0.0"
LOGIN_SERVICES = {21: "FTP", 22: "SSH", 23: "Telnet", 3389: "RDP"}
EVIDENCE_SAMPLE_SIZE = 10


@dataclass(frozen=True)
class PortScanConfig:
    min_ports: int = 15
    window_seconds: float = 10.0
    max_established_share: float = 0.5
    repeat_seconds: float = 10.0


@dataclass(frozen=True)
class HostSweepConfig:
    min_hosts: int = 10
    window_seconds: float = 10.0
    repeat_seconds: float = 10.0


@dataclass(frozen=True)
class BruteForceConfig:
    min_connections: int = 10
    window_seconds: float = 60.0
    ports: frozenset[int] = frozenset(LOGIN_SERVICES)
    repeat_seconds: float = 60.0


class PortScanDetector:
    """Many ports tried on one host in a short time, mostly not connecting."""

    RULE = "Port scan"
    ATTCK_IDS = ("T1046",)
    SEVERITY = "medium"
    CATEGORY = "reconnaissance"
    PROTOCOL = "tcp"
    DESCRIPTION = (
        "Many TCP ports tried on one host in a short time, mostly without "
        "completing a connection."
    )

    def __init__(self, config: PortScanConfig = PortScanConfig()):
        self._config = config
        self._attempted = SlidingDistinct(config.window_seconds)
        self._established = SlidingDistinct(config.window_seconds)
        self._cooldown = Cooldown(config.repeat_seconds)

    def observe(self, event: ConnectionEvent) -> Optional[Detection]:
        """Record a connection event; return a detection if a scan is seen."""
        key = (event.client, event.server)
        if event.kind is EventKind.ESTABLISHED:
            self._established.add(key, event.timestamp, event.server_port)
            return None

        ports = self._attempted.add(key, event.timestamp, event.server_port)
        if ports < self._config.min_ports or not self._cooldown.ready(key, event.timestamp):
            return None
        tried = self._attempted.items(key, event.timestamp)
        connected = self._established.items(key, event.timestamp) & tried
        share = len(connected) / len(tried)
        if share > self._config.max_established_share:
            return None

        self._cooldown.start(key, event.timestamp)
        return Detection(
            timestamp=event.timestamp,
            detector=DETECTOR_KIND,
            rule=self.RULE,
            category=self.CATEGORY,
            severity=self.SEVERITY,
            protocol="TCP",
            src_ip=event.client,
            src_port=None,
            dest_ip=event.server,
            dest_port=None,
            evidence={
                "distinct_ports": len(tried),
                "window_s": self._config.window_seconds,
                "established_share": round(share, 2),
                "sample_ports": sorted(tried)[:EVIDENCE_SAMPLE_SIZE],  # type: ignore[type-var]
            },
            attck_ids=self.ATTCK_IDS,
        )


class HostSweepDetector:
    """
    Many hosts in one network probed by one source in a short time.

    Probes are pings, TCP connection attempts and ARP requests. On a local
    network every address is resolved over ARP before any IP packet is
    sent, so a sweep of the local subnet shows up almost only as ARP.
    """

    RULE = "Host sweep"
    ATTCK_IDS = ("T1018",)
    SEVERITY = "medium"
    CATEGORY = "reconnaissance"
    PROTOCOL = "any"
    DESCRIPTION = (
        "Many hosts in one /24 network probed by pings, connection attempts "
        "or ARP requests in a short time."
    )

    def __init__(self, config: HostSweepConfig = HostSweepConfig()):
        self._config = config
        self._probed = SlidingDistinct(config.window_seconds)
        self._cooldown = Cooldown(config.repeat_seconds)

    def observe_probe(
        self, source: str, target: str, timestamp: float, protocol: str
    ) -> Optional[Detection]:
        """Record a ping or connection attempt; return a detection for a sweep."""
        network = _containing_network(target)
        key = (source, network)
        hosts = self._probed.add(key, timestamp, target)
        if hosts < self._config.min_hosts or not self._cooldown.ready(key, timestamp):
            return None

        self._cooldown.start(key, timestamp)
        probed = sorted(self._probed.items(key, timestamp), key=ipaddress.ip_address)  # type: ignore[arg-type]
        return Detection(
            timestamp=timestamp,
            detector=DETECTOR_KIND,
            rule=self.RULE,
            category=self.CATEGORY,
            severity=self.SEVERITY,
            protocol=protocol,
            src_ip=source,
            src_port=None,
            dest_ip=network,
            dest_port=None,
            evidence={
                "distinct_hosts": len(probed),
                "network": network,
                "window_s": self._config.window_seconds,
                "sample_hosts": [str(host) for host in probed[:EVIDENCE_SAMPLE_SIZE]],
            },
            attck_ids=self.ATTCK_IDS,
        )


class BruteForceDetector:
    """Many completed connections to one login service in a short time."""

    RULE = "Brute force"
    ATTCK_IDS = ("T1110.001",)
    SEVERITY = "high"
    CATEGORY = "brute-force"
    PROTOCOL = "tcp"
    DESCRIPTION = (
        "Many completed connections to one login service (FTP, SSH, Telnet, "
        "RDP) in a short time."
    )

    def __init__(self, config: BruteForceConfig = BruteForceConfig()):
        self._config = config
        self._connections = SlidingDistinct(config.window_seconds)
        self._cooldown = Cooldown(config.repeat_seconds)

    def observe(self, event: ConnectionEvent) -> Optional[Detection]:
        """Record a connection event; return a detection for brute force."""
        if event.kind is not EventKind.ESTABLISHED or event.server_port not in self._config.ports:
            return None
        key = (event.client, event.server, event.server_port)
        connections = self._connections.add(key, event.timestamp, event.client_port)
        if connections < self._config.min_connections or not self._cooldown.ready(
            key, event.timestamp
        ):
            return None

        self._cooldown.start(key, event.timestamp)
        return Detection(
            timestamp=event.timestamp,
            detector=DETECTOR_KIND,
            rule=self.RULE,
            category=self.CATEGORY,
            severity=self.SEVERITY,
            protocol="TCP",
            src_ip=event.client,
            src_port=None,
            dest_ip=event.server,
            dest_port=event.server_port,
            evidence={
                "connections": connections,
                "service": LOGIN_SERVICES.get(event.server_port, str(event.server_port)),
                "window_s": self._config.window_seconds,
                "established": True,
            },
            attck_ids=self.ATTCK_IDS,
        )


class BehaviourDetector:
    """Runs connection tracking and all behaviour detectors on each packet."""

    def __init__(
        self,
        port_scan: PortScanConfig = PortScanConfig(),
        host_sweep: HostSweepConfig = HostSweepConfig(),
        brute_force: BruteForceConfig = BruteForceConfig(),
        connections: Optional[ConnectionTable] = None,
    ):
        self.connections = connections or ConnectionTable()
        self._port_scan = PortScanDetector(port_scan)
        self._host_sweep = HostSweepDetector(host_sweep)
        self._brute_force = BruteForceDetector(brute_force)
        self._enabled = frozenset(
            (PortScanDetector.RULE, HostSweepDetector.RULE, BruteForceDetector.RULE)
        )

    def set_enabled(self, rules: Iterable[str]) -> None:
        """
        Choose which detectors report, by rule name.

        Switched-off detectors still follow traffic, so switching one back on
        doesn't start it with an empty history.
        """
        self._enabled = frozenset(rules)

    def inspect(self, packet: ParsedPacket) -> list[Detection]:
        """
        Update state with one packet and return any detections it completes.

        Args:
            packet: Parsed packet, in capture order

        Returns:
            list: Detections, usually empty
        """
        found: list[Optional[Detection]] = []
        if _is_arp_probe_of_another_host(packet):
            found.append(
                self._host_sweep.observe_probe(
                    packet.source_ip, packet.dest_ip, packet.timestamp, "ARP"
                )
            )
        if packet.protocol == "ICMP" and packet.icmp_type == ICMP_ECHO_REQUEST:
            found.append(
                self._host_sweep.observe_probe(
                    packet.source_ip, packet.dest_ip, packet.timestamp, "ICMP"
                )
            )
        event = self.connections.update(packet)
        if event is not None:
            found.append(self._port_scan.observe(event))
            found.append(self._brute_force.observe(event))
            if event.kind is EventKind.ATTEMPT:
                found.append(
                    self._host_sweep.observe_probe(
                        event.client, event.server, event.timestamp, "TCP"
                    )
                )
        return [d for d in found if d is not None and d.rule in self._enabled]


@dataclass(frozen=True)
class BehaviourRule:
    """
    How a behaviour detector is described to people and stored as a rule.

    Attributes:
        name: Rule name; detections use it as their rule
        description: What the detector looks for
        protocol: "tcp" or "any"
        severity: Severity of its detections
        category: Threat category
        attck_ids: MITRE ATT&CK technique IDs it looks for
        params: The thresholds it runs with
    """

    name: str
    description: str
    protocol: str
    severity: str
    category: str
    attck_ids: tuple[str, ...]
    params: dict[str, Any]


def behaviour_rules() -> list[BehaviourRule]:
    """Describe each behaviour detector with its default thresholds."""
    detectors: list[tuple[Any, Any]] = [
        (PortScanDetector, PortScanConfig()),
        (HostSweepDetector, HostSweepConfig()),
        (BruteForceDetector, BruteForceConfig()),
    ]
    return [
        BehaviourRule(
            name=detector.RULE,
            description=detector.DESCRIPTION,
            protocol=detector.PROTOCOL,
            severity=detector.SEVERITY,
            category=detector.CATEGORY,
            attck_ids=detector.ATTCK_IDS,
            params={
                key: sorted(value) if isinstance(value, frozenset) else value
                for key, value in asdict(config).items()
            },
        )
        for detector, config in detectors
    ]


def _is_arp_probe_of_another_host(packet: ParsedPacket) -> bool:
    """
    Whether a packet is an ARP request asking about some other address.

    Leaves out replies, ARP probes (sender 0.0.0.0, a host checking its own
    address is free) and gratuitous ARP (a host announcing its own address).
    """
    return (
        packet.protocol == "ARP"
        and packet.arp_op == ARP_REQUEST
        and packet.source_ip != UNSPECIFIED_ADDRESS
        and packet.source_ip != packet.dest_ip
    )


def _containing_network(address: str) -> str:
    """The /24 (IPv4) or /64 (IPv6) network an address belongs to."""
    ip = ipaddress.ip_address(address)
    prefix = 24 if ip.version == 4 else 64
    return str(ipaddress.ip_network(f"{address}/{prefix}", strict=False))
