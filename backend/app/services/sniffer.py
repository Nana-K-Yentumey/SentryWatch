"""
Packet sniffer service using Scapy.

This module handles raw packet capture from network interfaces.
It provides both synchronous and asynchronous capture capabilities.
"""

import threading
import time
from typing import Callable, List, Optional

from scapy.all import AsyncSniffer, conf, sniff
from scapy.error import Scapy_Exception

from app.core.config import settings
from app.core.logging import ids_logger
from app.core.permissions import validate_interface, verify_capture_permissions
from app.services.packet_decoder import CapturedPacket, decode_packet


class PacketSniffer:
    """
    Network packet sniffer using Scapy.

    Captures packets from a specified network interface and
    converts them to CapturedPacket objects for analysis.

    Attributes:
        interface: Network interface to capture from
        filter: BPF filter string
        is_running: Whether the sniffer is currently active
    """

    def __init__(
        self,
        interface: Optional[str] = None,
        capture_filter: Optional[str] = None,
        async_sniffer: Callable[..., AsyncSniffer] = AsyncSniffer,
    ):
        """
        Initialize the packet sniffer.

        Args:
            interface: Network interface name (default from config)
            capture_filter: BPF filter string (default from config)
            async_sniffer: Builds Scapy's background capture (replaceable in tests)
        """
        self.interface = interface or settings.NETWORK_INTERFACE
        self.filter = capture_filter or settings.CAPTURE_FILTER
        self.is_running = False
        self._async_sniffer = async_sniffer
        # Guards the current capture: start, stop and the watcher that
        # notices a capture ending on its own all change it.
        self._lock = threading.Lock()
        self._capture: Optional[AsyncSniffer] = None
        self._stopping = False

        ids_logger.info(
            f"PacketSniffer initialized - Interface: {self.interface}, Filter: {self.filter}"
        )

    def verify_setup(self) -> tuple:
        """
        Verify sniffer can operate (permissions, interface).

        Returns:
            tuple: (success, message)
        """
        # Check permissions
        perm_ok, perm_msg = verify_capture_permissions()
        if not perm_ok:
            return False, perm_msg

        # Validate interface
        if not validate_interface(self.interface):
            return False, f"Interface '{self.interface}' not available"

        return True, "Sniffer setup verified"

    def _parse_packet(self, packet) -> Optional[CapturedPacket]:
        """
        Parse a Scapy packet into CapturedPacket.

        Args:
            packet: Raw Scapy packet

        Returns:
            CapturedPacket: Parsed packet or None if not IP
        """
        return decode_packet(packet)

    def capture_packets(
        self,
        count: int = 0,
        timeout: Optional[int] = None,
        callback: Optional[Callable[[CapturedPacket], None]] = None,
    ) -> List[CapturedPacket]:
        """
        Capture packets synchronously.

        Args:
            count: Number of packets to capture (0 = unlimited)
            timeout: Capture timeout in seconds
            callback: Function to call for each captured packet

        Returns:
            list: List of CapturedPacket objects
        """
        captured_packets = []

        def packet_handler(packet):
            parsed = self._parse_packet(packet)
            if parsed:
                captured_packets.append(parsed)
                if callback:
                    callback(parsed)

        ids_logger.info(f"Starting packet capture (count={count}, timeout={timeout})")

        try:
            # Suppress Scapy warnings
            conf.verb = 0

            sniff(
                iface=self.interface,
                filter=self.filter,
                prn=packet_handler,
                count=count if count > 0 else 0,
                timeout=timeout,
                store=False,
            )

        except PermissionError:
            ids_logger.error("Permission denied - run with sudo or set CAP_NET_RAW")
        except Exception as e:
            ids_logger.error(f"Capture error: {e}")

        ids_logger.info(f"Capture complete - {len(captured_packets)} packets")
        return captured_packets

    def start_async_capture(
        self,
        callback: Callable[[CapturedPacket], None],
        on_failure: Optional[Callable[[str], None]] = None,
    ) -> bool:
        """
        Start capturing in the background.

        Args:
            callback: Called with each decoded packet
            on_failure: Called with the reason if the capture ends without
                being stopped, such as when the interface goes down

        Returns:
            bool: Whether capture started
        """
        with self._lock:
            if self.is_running:
                ids_logger.warning("Capture already running")
                return False
            ok, msg = self.verify_setup()
            if not ok:
                ids_logger.error(f"Cannot start capture: {msg}")
                return False

            def packet_handler(packet) -> None:
                parsed = self._parse_packet(packet)
                if parsed:
                    callback(parsed)

            conf.verb = 0
            capture = self._async_sniffer(
                iface=self.interface, filter=self.filter, prn=packet_handler, store=False
            )
            capture.start()
            if not _wait_until_running(capture):
                ids_logger.error(f"Capture failed to start: {capture.exception}")
                return False
            self._capture = capture
            self._stopping = False
            self.is_running = True

        threading.Thread(
            target=self._watch, args=(capture, on_failure), daemon=True, name="capture-watch"
        ).start()
        ids_logger.info("Async packet capture started")
        return True

    def _watch(self, capture: AsyncSniffer, on_failure: Optional[Callable[[str], None]]) -> None:
        """Wait for a capture to end, and report it if nobody stopped it."""
        if capture.thread is not None:
            capture.thread.join()
        with self._lock:
            if self._capture is not capture:
                return  # an earlier capture; a newer one is current
            self._capture = None
            self.is_running = False
            stopped_on_purpose = self._stopping
        if stopped_on_purpose:
            ids_logger.info("Async capture loop ended")
            return
        reason = str(capture.exception or "capture ended unexpectedly")
        ids_logger.error(f"Async capture error: {reason}")
        if on_failure is not None:
            on_failure(reason)

    def stop_capture(self):
        """Stop the background capture and wait for it to end."""
        with self._lock:
            capture = self._capture
            if capture is None:
                return
            self._stopping = True
        ids_logger.info("Stopping packet capture...")
        try:
            capture.stop(join=True)
        except Scapy_Exception as e:
            # It had already ended; the watcher deals with that.
            ids_logger.debug(f"Capture was no longer running: {e}")
        with self._lock:
            if self._capture is capture:
                self._capture = None
                self.is_running = False


def _wait_until_running(capture: AsyncSniffer, timeout_seconds: float = 5.0) -> bool:
    """
    Wait for a just-started capture to begin sniffing.

    Scapy can only stop a capture once it is running, so start doesn't
    return before then. Returns False if the capture died instead.
    """
    deadline = time.monotonic() + timeout_seconds
    while not capture.running:
        if capture.thread is None or not capture.thread.is_alive() or time.monotonic() > deadline:
            return False
        time.sleep(0.01)
    return True
