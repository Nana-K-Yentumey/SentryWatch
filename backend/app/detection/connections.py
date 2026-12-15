"""
TCP connection tracking for behaviour detection.

Follows each TCP handshake far enough to tell an attempted connection from
an established one. Completing a handshake needs the server's replies to
reach the client: the client's final ACK must acknowledge the sequence
number the server chose in its SYN-ACK, which a spoofed source never sees.
So a spoofed source address cannot establish a connection, and detections
built on established connections are safe grounds for automatic responses.
"""

from collections import OrderedDict
from dataclasses import dataclass
from enum import Enum
from typing import Optional

from app.detection.ssh import SshAuthState
from app.services.parser import ParsedPacket

DEFAULT_CAPACITY = 65_536
DEFAULT_IDLE_TIMEOUT_SECONDS = 300.0
SEQUENCE_SPACE = 2**32


class ConnectionState(Enum):
    ATTEMPTED = "attempted"  # SYN seen
    ANSWERED = "answered"  # SYN-ACK seen
    ESTABLISHED = "established"  # client's ACK after the SYN-ACK
    RESET = "reset"
    CLOSED = "closed"


class EventKind(Enum):
    ATTEMPT = "attempt"
    ESTABLISHED = "established"


ConnectionKey = tuple[str, int, str, int]  # client, client port, server, server port


@dataclass
class Connection:
    """One tracked TCP connection, oriented from client to server."""

    client: str
    client_port: int
    server: str
    server_port: int
    state: ConnectionState
    first_seen: float
    last_seen: float
    # Stays True once the handshake completed, even after a reset or close:
    # the response policy needs to know a real connection existed.
    was_established: bool = False
    # Initial sequence numbers from the SYN and the SYN-ACK: the handshake
    # only completes when each side acknowledges the other's plus one.
    client_isn: Optional[int] = None
    server_isn: Optional[int] = None
    # Two SYN-ACKs that disagree mean someone answered in the server's name;
    # such a connection is never treated as established.
    conflicting_answers: bool = False
    # Authentication progress, followed only on established SSH connections.
    ssh_auth: Optional[SshAuthState] = None


@dataclass(frozen=True)
class ConnectionEvent:
    """
    A step in a connection's life that detectors care about.

    Attributes:
        kind: ATTEMPT when a new connection is opened, ESTABLISHED when its
            handshake completes
        client: Address that opened the connection
        client_port: Port it opened it from
        server: Address it connected to
        server_port: Port it connected to
        timestamp: Capture time of the packet that caused the event
    """

    kind: EventKind
    client: str
    client_port: int
    server: str
    server_port: int
    timestamp: float


class ConnectionTable:
    """
    Tracks TCP connections in a size-limited table.

    Only a SYN without ACK creates an entry, so packets that belong to no
    known connection (such as a flood of stray ACKs) add no state. When the
    table is full the least recently seen connection is evicted, and
    connections idle for longer than the timeout are dropped. Both are
    counted, so it is visible when tracking is under pressure.
    """

    def __init__(
        self,
        capacity: int = DEFAULT_CAPACITY,
        idle_timeout_seconds: float = DEFAULT_IDLE_TIMEOUT_SECONDS,
    ):
        """
        Args:
            capacity: Most connections tracked at once
            idle_timeout_seconds: Drop connections with no packets for this long
        """
        if capacity < 1:
            raise ValueError("capacity must be at least 1")
        self._capacity = capacity
        self._idle_timeout = idle_timeout_seconds
        self._connections: OrderedDict[ConnectionKey, Connection] = OrderedDict()
        self.evictions = 0
        self.expirations = 0

    def __len__(self) -> int:
        return len(self._connections)

    def get(self, key: ConnectionKey) -> Optional[Connection]:
        """Return the connection with this key, if tracked."""
        return self._connections.get(key)

    def find(self, packet: ParsedPacket) -> Optional[tuple[Connection, bool]]:
        """
        The tracked connection a TCP packet belongs to.

        Returns:
            tuple: The connection, and whether its client sent the packet;
            None for packets of no tracked connection
        """
        if packet.protocol != "TCP" or packet.source_port is None or packet.dest_port is None:
            return None
        forward = (packet.source_ip, packet.source_port, packet.dest_ip, packet.dest_port)
        connection = self._connections.get(forward)
        if connection is not None:
            return connection, True
        reverse = (packet.dest_ip, packet.dest_port, packet.source_ip, packet.source_port)
        connection = self._connections.get(reverse)
        return (connection, False) if connection is not None else None

    def update(self, packet: ParsedPacket) -> Optional[ConnectionEvent]:
        """
        Record a packet and return the event it caused, if any.

        Args:
            packet: Any parsed packet; non-TCP packets are ignored

        Returns:
            ConnectionEvent: ATTEMPT for a new connection, ESTABLISHED when a
            handshake completes, otherwise None
        """
        if packet.protocol != "TCP" or packet.source_port is None or packet.dest_port is None:
            return None
        self._expire_idle(packet.timestamp)
        flags = set(packet.flags or "")
        forward: ConnectionKey = (
            packet.source_ip,
            packet.source_port,
            packet.dest_ip,
            packet.dest_port,
        )
        reverse: ConnectionKey = (
            packet.dest_ip,
            packet.dest_port,
            packet.source_ip,
            packet.source_port,
        )

        if "S" in flags and "A" not in flags:
            return self._open(forward, packet.timestamp, packet.tcp_seq)

        key = forward if forward in self._connections else reverse
        connection = self._touch(key, packet.timestamp)
        if connection is None:
            return None

        if "R" in flags:
            connection.state = ConnectionState.RESET
        elif "S" in flags and "A" in flags and key == reverse:
            self._answer(connection, packet)
        elif "F" in flags:
            connection.state = ConnectionState.CLOSED
        elif (
            "A" in flags
            and key == forward
            and connection.state is ConnectionState.ANSWERED
            and not connection.conflicting_answers
            and packet.tcp_ack is not None
            and packet.tcp_ack == _next_sequence(connection.server_isn)
        ):
            connection.state = ConnectionState.ESTABLISHED
            connection.was_established = True
            return self._event(EventKind.ESTABLISHED, connection, packet.timestamp)
        return None

    @staticmethod
    def _answer(connection: Connection, packet: ParsedPacket) -> None:
        """Record a SYN-ACK that acknowledges the client's SYN."""
        if packet.tcp_seq is None or packet.tcp_ack != _next_sequence(connection.client_isn):
            return
        if connection.state is ConnectionState.ATTEMPTED:
            connection.server_isn = packet.tcp_seq
            connection.state = ConnectionState.ANSWERED
        elif (
            connection.state is ConnectionState.ANSWERED and packet.tcp_seq != connection.server_isn
        ):
            connection.conflicting_answers = True

    def _open(
        self, key: ConnectionKey, timestamp: float, client_isn: Optional[int]
    ) -> Optional[ConnectionEvent]:
        existing = self._touch(key, timestamp)
        if existing is not None and existing.state in (
            ConnectionState.ATTEMPTED,
            ConnectionState.ANSWERED,
        ):
            return None  # a retransmitted SYN, not a new attempt
        connection = Connection(
            *key, ConnectionState.ATTEMPTED, timestamp, timestamp, client_isn=client_isn
        )
        self._connections[key] = connection
        self._connections.move_to_end(key)
        while len(self._connections) > self._capacity:
            self._connections.popitem(last=False)
            self.evictions += 1
        return self._event(EventKind.ATTEMPT, connection, timestamp)

    def _touch(self, key: ConnectionKey, timestamp: float) -> Optional[Connection]:
        connection = self._connections.get(key)
        if connection is not None:
            connection.last_seen = timestamp
            self._connections.move_to_end(key)
        return connection

    def _expire_idle(self, now: float) -> None:
        # Entries are kept in least-recently-seen order, so idle ones are first.
        while self._connections:
            oldest = next(iter(self._connections.values()))
            if now - oldest.last_seen <= self._idle_timeout:
                return
            self._connections.popitem(last=False)
            self.expirations += 1

    @staticmethod
    def _event(kind: EventKind, connection: Connection, timestamp: float) -> ConnectionEvent:
        return ConnectionEvent(
            kind=kind,
            client=connection.client,
            client_port=connection.client_port,
            server=connection.server,
            server_port=connection.server_port,
            timestamp=timestamp,
        )


def _next_sequence(sequence: Optional[int]) -> Optional[int]:
    """The number that acknowledges a SYN with this sequence number."""
    return None if sequence is None else (sequence + 1) % SEQUENCE_SPACE
