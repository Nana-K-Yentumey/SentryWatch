"""Tests for TCP connection tracking."""

import pytest
from scapy.layers.inet import ICMP, IP, TCP

from app.detection.connections import (
    ConnectionState,
    ConnectionTable,
    EventKind,
)
from tests.test_detection.conftest import parse

CLIENT, SERVER = "10.0.0.5", "10.0.0.9"
KEY = (CLIENT, 40000, SERVER, 22)
# Initial sequence numbers: each side picks one, and the other acknowledges it plus one.
CLIENT_ISN, SERVER_ISN = 1000, 5000


def from_client(
    flags: str,
    t: float = 0.0,
    sport: int = 40000,
    dport: int = 22,
    seq: int = CLIENT_ISN,
    ack: int = 0,
):
    tcp = TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack)
    return parse(IP(src=CLIENT, dst=SERVER) / tcp, t)


def from_server(
    flags: str,
    t: float = 0.0,
    sport: int = 22,
    dport: int = 40000,
    seq: int = SERVER_ISN,
    ack: int = CLIENT_ISN + 1,
):
    tcp = TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack)
    return parse(IP(src=SERVER, dst=CLIENT) / tcp, t)


def client_ack(t: float = 0.0, sport: int = 40000, ack: int = SERVER_ISN + 1):
    """The client's ACK completing the handshake."""
    return from_client("A", t, sport=sport, seq=CLIENT_ISN + 1, ack=ack)


def handshake(table: ConnectionTable, t: float = 0.0, sport: int = 40000):
    events = [
        table.update(from_client("S", t, sport=sport)),
        table.update(from_server("SA", t + 0.001, dport=sport)),
        table.update(client_ack(t + 0.002, sport=sport)),
    ]
    return [e for e in events if e is not None]


class TestHandshake:
    def test_syn_opens_an_attempt(self):
        table = ConnectionTable()

        event = table.update(from_client("S", t=5.0))

        assert event is not None
        assert event.kind is EventKind.ATTEMPT
        assert (event.client, event.server, event.server_port) == (CLIENT, SERVER, 22)
        assert event.timestamp == 5.0
        assert table.get(KEY).state is ConnectionState.ATTEMPTED

    def test_full_handshake_reports_established(self):
        table = ConnectionTable()

        events = handshake(table)

        assert [e.kind for e in events] == [EventKind.ATTEMPT, EventKind.ESTABLISHED]
        assert table.get(KEY).state is ConnectionState.ESTABLISHED

    def test_ack_that_does_not_acknowledge_the_syn_ack_does_not_establish(self):
        # A forged source never sees the server's SYN-ACK, so it can only
        # guess the sequence number to acknowledge.
        table = ConnectionTable()
        table.update(from_client("S"))
        table.update(from_server("SA"))

        assert table.update(client_ack(ack=12345)) is None
        assert table.get(KEY).state is ConnectionState.ANSWERED
        assert table.get(KEY).was_established is False

    def test_correct_ack_after_a_wrong_one_still_establishes(self):
        table = ConnectionTable()
        table.update(from_client("S"))
        table.update(from_server("SA"))
        table.update(client_ack(ack=12345))

        event = table.update(client_ack(t=0.1))

        assert event is not None and event.kind is EventKind.ESTABLISHED

    def test_syn_ack_that_does_not_acknowledge_the_syn_is_ignored(self):
        table = ConnectionTable()
        table.update(from_client("S"))

        table.update(from_server("SA", ack=777))
        event = table.update(client_ack())

        assert event is None
        assert table.get(KEY).state is ConnectionState.ATTEMPTED

    def test_retransmitted_syn_ack_still_establishes(self):
        table = ConnectionTable()
        table.update(from_client("S"))
        table.update(from_server("SA"))
        table.update(from_server("SA", t=1.0))

        event = table.update(client_ack(t=1.1))

        assert event is not None and event.kind is EventKind.ESTABLISHED

    def test_conflicting_syn_acks_never_establish(self):
        # Someone else answered for the server: a forged SYN-ACK racing the
        # real one. Neither can be trusted.
        table = ConnectionTable()
        table.update(from_client("S"))
        table.update(from_server("SA", seq=SERVER_ISN))
        table.update(from_server("SA", seq=SERVER_ISN + 99_999))

        assert table.update(client_ack()) is None
        assert table.update(client_ack(ack=SERVER_ISN + 100_000)) is None
        assert table.get(KEY).was_established is False

    def test_sequence_numbers_wrap_around(self):
        table = ConnectionTable()
        table.update(from_client("S", seq=2**32 - 1))
        table.update(from_server("SA", seq=2**32 - 1, ack=0))

        event = table.update(from_client("A", seq=0, ack=0))

        assert event is not None and event.kind is EventKind.ESTABLISHED

    def test_syn_ack_alone_does_not_establish(self):
        table = ConnectionTable()
        table.update(from_client("S"))

        assert table.update(from_server("SA")) is None
        assert table.get(KEY).state is ConnectionState.ANSWERED

    def test_established_is_reported_once(self):
        table = ConnectionTable()
        handshake(table)

        assert table.update(from_client("PA", t=1.0)) is None
        assert table.update(from_client("A", t=1.1)) is None

    def test_retransmitted_syn_is_not_a_new_attempt(self):
        table = ConnectionTable()
        table.update(from_client("S", t=0.0))

        assert table.update(from_client("S", t=1.0)) is None

    def test_reset_from_server_marks_connection_reset(self):
        table = ConnectionTable()
        table.update(from_client("S"))

        table.update(from_server("RA"))

        assert table.get(KEY).state is ConnectionState.RESET

    def test_fin_marks_connection_closed(self):
        table = ConnectionTable()
        handshake(table)

        table.update(from_client("FA", t=1.0))

        assert table.get(KEY).state is ConnectionState.CLOSED

    def test_new_syn_after_reset_is_a_new_attempt(self):
        table = ConnectionTable()
        table.update(from_client("S"))
        table.update(from_server("RA"))

        event = table.update(from_client("S", t=1.0))

        assert event is not None and event.kind is EventKind.ATTEMPT


class TestNoStateFromStrayPackets:
    @pytest.mark.parametrize("flags", ["A", "PA", "SA", "R", "FA"])
    def test_packets_for_unknown_connections_add_nothing(self, flags: str):
        table = ConnectionTable()

        assert table.update(from_client(flags)) is None
        assert len(table) == 0

    def test_non_tcp_packets_are_ignored(self):
        table = ConnectionTable()

        assert table.update(parse(IP(src=CLIENT, dst=SERVER) / ICMP())) is None
        assert len(table) == 0


class TestLimits:
    def test_full_table_evicts_least_recently_seen(self):
        table = ConnectionTable(capacity=2)
        table.update(from_client("S", t=0.0, sport=1))
        table.update(from_client("S", t=1.0, sport=2))
        table.update(from_client("A", t=2.0, sport=1))  # touch connection 1

        table.update(from_client("S", t=3.0, sport=3))

        assert len(table) == 2
        assert table.evictions == 1
        assert table.get((CLIENT, 2, SERVER, 22)) is None
        assert table.get((CLIENT, 1, SERVER, 22)) is not None

    def test_idle_connections_expire(self):
        table = ConnectionTable(idle_timeout_seconds=10)
        table.update(from_client("S", t=0.0, sport=1))
        table.update(from_client("S", t=5.0, sport=2))

        table.update(from_client("S", t=12.0, sport=3))

        assert table.get((CLIENT, 1, SERVER, 22)) is None
        assert table.get((CLIENT, 2, SERVER, 22)) is not None
        assert table.expirations == 1

    def test_capacity_must_be_positive(self):
        with pytest.raises(ValueError):
            ConnectionTable(capacity=0)


class TestWasEstablished:
    def test_remembered_after_a_reset(self):
        table = ConnectionTable()
        handshake(table)

        table.update(from_server("RA", t=1.0))

        connection = table.get(KEY)
        assert connection.state is ConnectionState.RESET
        assert connection.was_established

    def test_false_for_an_unanswered_attempt(self):
        table = ConnectionTable()
        table.update(from_client("S"))

        assert not table.get(KEY).was_established
