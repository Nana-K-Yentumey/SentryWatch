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
from typing import Any, NamedTuple, Optional

from app.detection.connections import Connection, ConnectionEvent, ConnectionTable, EventKind
from app.detection.models import Detection
from app.detection.ssh import SSH_PORT, SshAuthState
from app.detection.windows import Cooldown, SlidingDistinct
from app.services.parser import ParsedPacket

DETECTOR_KIND = "behaviour"
ICMP_ECHO_REQUEST = 8
ARP_REQUEST = 1
UNSPECIFIED_ADDRESS = "0.0.0.0"
LOGIN_SERVICES = {21: "FTP", 22: "SSH", 23: "Telnet", 3389: "RDP"}
EVIDENCE_SAMPLE_SIZE = 10
# Only the first bytes of a payload are needed to recognise SSH's NEWKEYS.
SSH_HEADER_HEX_CHARS = 12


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


class LoginAttempt(NamedTuple):
    """
    One login attempt, as the brute-force detector counts it.

    Attributes:
        client_port: The client port of the connection it was made on
        number: 0 for the connection's first attempt, then 1, 2, ... for
            each further one inferred inside it
    """

    client_port: int
    number: int = 0


@dataclass(frozen=True)
class BruteForceConfig:
    min_attempts: int = 10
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
        "Many TCP ports tried on one host in a short time, mostly without completing a connection."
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
    """
    Many login attempts to one login service in a short time.

    Each completed connection counts as one attempt. SSH allows several
    passwords on one connection, so there each failed login inferred from
    the encrypted traffic (app.detection.ssh) after the first adds one more:
    the first is the attempt the connection already counts.
    """

    RULE = "Brute force"
    ATTCK_IDS = ("T1110.001",)
    SEVERITY = "high"
    CATEGORY = "brute-force"
    PROTOCOL = "tcp"
    DESCRIPTION = (
        "Many login attempts to one login service (FTP, SSH, Telnet, RDP) in a short time: "
        "completed connections, plus further failed SSH logins inferred inside them."
    )

    def __init__(self, config: BruteForceConfig = BruteForceConfig()):
        self._config = config
        self._attempts = SlidingDistinct(config.window_seconds)
        self._cooldown = Cooldown(config.repeat_seconds)

    def observe(self, event: ConnectionEvent) -> Optional[Detection]:
        """Record a connection event; return a detection for brute force."""
        if event.kind is not EventKind.ESTABLISHED:
            return None
        key = (event.client, event.server, event.server_port)
        return self._record(key, event.timestamp, LoginAttempt(event.client_port))

    def observe_failed_login(self, connection: Connection, timestamp: float) -> Optional[Detection]:
        """
        Record a failed login inferred inside an established connection.

        Args:
            connection: The connection, whose ssh_auth holds the failures so far
            timestamp: Capture time of the server's failure reply

        Returns:
            Detection: if this attempt completes a brute force, otherwise None
        """
        failures = connection.ssh_auth.failures if connection.ssh_auth else 1
        key = (connection.client, connection.server, connection.server_port)
        return self._record(key, timestamp, LoginAttempt(connection.client_port, failures - 1))

    def _record(
        self, key: tuple[str, str, int], timestamp: float, attempt: LoginAttempt
    ) -> Optional[Detection]:
        client, server, server_port = key
        if server_port not in self._config.ports:
            return None
        attempts = self._attempts.add(key, timestamp, attempt)
        if attempts < self._config.min_attempts or not self._cooldown.ready(key, timestamp):
            return None

        self._cooldown.start(key, timestamp)
        connections = sum(
            1
            for seen in self._attempts.items(key, timestamp)
            if isinstance(seen, LoginAttempt) and seen.number == 0
        )
        return Detection(
            timestamp=timestamp,
            detector=DETECTOR_KIND,
            rule=self.RULE,
            category=self.CATEGORY,
            severity=self.SEVERITY,
            protocol="TCP",
            src_ip=client,
            src_port=None,
            dest_ip=server,
            dest_port=server_port,
            evidence={
                "attempts": attempts,
                "connections": connections,
                "service": LOGIN_SERVICES.get(server_port, str(server_port)),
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
        failed_login = self._follow_ssh_auth(packet)
        if failed_login is not None:
            found.append(self._brute_force.observe_failed_login(failed_login, packet.timestamp))
        return [d for d in found if d is not None and d.rule in self._enabled]

    def _follow_ssh_auth(self, packet: ParsedPacket) -> Optional[Connection]:
        """
        Follow authentication on established SSH connections.

        Returns:
            Connection: the packet's connection if the packet answers a
            failed login, otherwise None
        """
        if packet.payload_size == 0 or SSH_PORT not in (packet.source_port, packet.dest_port):
            return None
        found = self.connections.find(packet)
        if found is None:
            return None
        connection, from_client = found
        if not connection.was_established or connection.server_port != SSH_PORT:
            return None
        if connection.ssh_auth is None:
            connection.ssh_auth = SshAuthState()
        header = bytes.fromhex(packet.payload_hex[:SSH_HEADER_HEX_CHARS])
        if connection.ssh_auth.observe(from_client, header, packet.payload_size):
            return connection
        return None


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
