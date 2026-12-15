"""Tests for inferring failed SSH logins from encrypted traffic."""

import pytest

from app.detection.ssh import SshAuthState, starts_with_newkeys

# An SSH binary packet holding only NEWKEYS (message 21), with minimum padding.
NEWKEYS = bytes([0, 0, 0, 12, 10, 21]) + bytes(10)
KEXINIT_HEADER = bytes([0, 0, 3, 132, 8, 20])

# Client (True) and server (False) data packets up to the end of key
# exchange, with sizes from hydra's connections in the development recording.
KEY_EXCHANGE = [
    (True, b"SSH-2.0-libssh_0.10.6\r\n"),
    (False, b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n"),
    (True, KEXINIT_HEADER + bytes(898)),
    (False, bytes(1120)),
    (True, bytes(48)),
    (False, bytes(492)),
    (True, NEWKEYS),
]


def encrypted(from_client: bool, size: int) -> tuple[bool, bytes]:
    return from_client, bytes([0xA5]) * size


def failed_attempts(count: int) -> list[tuple[bool, bytes]]:
    """A password request answered by the 52-byte failure reply, count times."""
    return [packet for _ in range(count) for packet in (encrypted(True, 84), encrypted(False, 52))]


START_AUTH = [
    encrypted(True, 44),  # ask to start authentication
    encrypted(False, 44),  # accepted
    encrypted(True, 68),  # "none": which login methods are allowed?
    encrypted(False, 52),  # failure reply listing them
]


# Whole authentication phases, as seen in the development recording.
FAILED_HYDRA_CONNECTION = (
    KEY_EXCHANGE
    + START_AUTH
    + failed_attempts(5)
    + [encrypted(True, 84), encrypted(False, 76)]  # disconnected after the sixth
)
# The OpenSSH client run by sshpass: one wrong password, then it gives up.
ONE_PASSWORD_CONNECTION = KEY_EXCHANGE + START_AUTH + failed_attempts(1)
SUCCESSFUL_LOGIN = (
    KEY_EXCHANGE
    + START_AUTH
    + [encrypted(True, 148), encrypted(False, 28), encrypted(True, 112), encrypted(False, 628)]
)


def feed(packets: list[tuple[bool, bytes]]) -> SshAuthState:
    state = SshAuthState()
    for from_client, payload in packets:
        state.observe(from_client, payload, len(payload))
    return state


class TestStartsWithNewkeys:
    def test_recognises_newkeys(self):
        assert starts_with_newkeys(NEWKEYS)

    def test_recognises_newkeys_with_extra_padding(self):
        assert starts_with_newkeys(bytes([0, 0, 0, 28, 26, 21]) + bytes(26))

    def test_recognises_newkeys_followed_by_more_data(self):
        assert starts_with_newkeys(NEWKEYS + bytes(44))

    def test_other_messages_are_not_newkeys(self):
        assert not starts_with_newkeys(KEXINIT_HEADER + bytes(10))

    def test_short_payloads_are_not_newkeys(self):
        assert not starts_with_newkeys(NEWKEYS[:5])


class TestSshAuthState:
    def test_counts_each_failed_password_on_a_hydra_connection(self):
        state = feed(FAILED_HYDRA_CONNECTION)

        assert state.failures == 5
        assert state.finished

    def test_successful_login_counts_nothing(self):
        # The office client's login: a different reply to the password, then a session.
        assert feed(SUCCESSFUL_LOGIN).failures == 0

    def test_same_sized_session_output_after_login_counts_nothing(self):
        packets = KEY_EXCHANGE + START_AUTH + [encrypted(True, 148), encrypted(False, 28)]
        packets += [encrypted(True, 36), encrypted(False, 60)] * 6

        assert feed(packets).failures == 0

    def test_failed_password_before_a_successful_one(self):
        packets = KEY_EXCHANGE + START_AUTH + failed_attempts(1)
        packets += [encrypted(True, 84), encrypted(False, 28), encrypted(False, 628)]

        assert feed(packets).failures == 1

    def test_one_extra_server_message_before_the_replies(self):
        packets = KEY_EXCHANGE + [encrypted(False, 60)] + START_AUTH + failed_attempts(3)

        assert feed(packets).failures == 3

    def test_repeat_without_a_client_request_is_not_an_attempt(self):
        # A retransmitted failure reply.
        packets = KEY_EXCHANGE + START_AUTH + failed_attempts(2) + [encrypted(False, 52)]

        assert feed(packets).failures == 2

    def test_failure_run_starting_late_counts_nothing(self):
        packets = KEY_EXCHANGE + START_AUTH + [encrypted(True, 148), encrypted(False, 28)]
        packets += [encrypted(True, 100), encrypted(False, 90)] * 4

        assert feed(packets).failures == 0

    def test_nothing_counts_before_newkeys(self):
        packets = KEY_EXCHANGE[:-1] + START_AUTH + failed_attempts(4)

        assert feed(packets).failures == 0

    def test_banner_only_connection_counts_nothing(self):
        # A monitoring port check: the server's banner, then the client closes.
        assert feed(KEY_EXCHANGE[1:2]).failures == 0

    @pytest.mark.parametrize("from_client", [True, False])
    def test_empty_packets_are_ignored(self, from_client: bool):
        state = feed(KEY_EXCHANGE + START_AUTH)

        assert state.observe(from_client, b"", 0) is False
        assert state.failures == 0
