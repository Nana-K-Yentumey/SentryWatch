"""
Failed SSH logins, inferred from encrypted traffic.

SSH encrypts everything after key exchange, but the sizes stay visible.
The server answers every failed authentication with the same message, the
list of login methods still allowed, so on one connection every failure
reply has the same size. The rule is planned and explained in
docs/DETECTION-HISTORY.md ("password attempts inside SSH connections").
"""

from dataclasses import dataclass
from typing import Optional

SSH_PORT = 22
MSG_NEWKEYS = 21
# A binary packet starts with uint32 packet length, then one byte of padding
# length, then the message code.
_HEADER_SIZE = 6
# The failure run may start at the server's second or third encrypted packet:
# the first only accepts the request to start authentication, and a server
# may send one extra message before the replies.
_RUN_STARTS = (2, 3)


def starts_with_newkeys(payload: bytes) -> bool:
    """
    Whether a TCP payload begins with an SSH NEWKEYS message.

    NEWKEYS is the last message sent in cleartext: everything after it on
    that side of the connection is encrypted.
    """
    if len(payload) < _HEADER_SIZE:
        return False
    packet_length = int.from_bytes(payload[:4], "big")
    padding_length = payload[4]
    message_length = packet_length - padding_length - 1
    return payload[5] == MSG_NEWKEYS and message_length == 1


@dataclass
class SshAuthState:
    """
    Where one SSH connection is in authentication, as seen from outside.

    Attributes:
        encrypted: The client's NEWKEYS has been seen
        server_packets: Server data packets since then
        previous_size: Size of the last server data packet
        client_spoke: The client sent data since the last server packet
        failure_size: Size of the failure reply, once a run is found
        failures: Failed attempts inferred so far
        finished: Authentication is over; nothing more is counted
    """

    encrypted: bool = False
    server_packets: int = 0
    previous_size: Optional[int] = None
    client_spoke: bool = False
    failure_size: Optional[int] = None
    failures: int = 0
    finished: bool = False

    def observe(self, from_client: bool, payload: bytes, size: int) -> bool:
        """
        Record one data packet of the connection.

        Args:
            from_client: Sent by the client rather than the server
            payload: The packet's TCP payload, possibly truncated
            size: The payload's full size in bytes

        Returns:
            bool: True if the packet is a reply to a failed attempt
        """
        if self.finished or size == 0:
            return False
        if from_client:
            self.client_spoke = True
            if not self.encrypted and starts_with_newkeys(payload):
                self.encrypted = True
            return False
        if not self.encrypted:
            return False
        return self._observe_server_reply(size)

    def _observe_server_reply(self, size: int) -> bool:
        self.server_packets += 1
        answers_request = self.client_spoke
        self.client_spoke = False
        previous, self.previous_size = self.previous_size, size

        if self.failure_size is None:
            run_starts_here = self.server_packets - 1 in _RUN_STARTS and size == previous
            if not (run_starts_here and answers_request):
                if self.server_packets > max(_RUN_STARTS):
                    self.finished = True  # no failure run where authentication happens
                return False
            self.failure_size = size
        elif size != self.failure_size:
            self.finished = True  # a success, or the server disconnecting
            return False
        elif not answers_request:
            # A repeat with no client packet before it is a retransmission or
            # a second message, not the answer to another attempt.
            return False

        self.failures += 1
        return True
