"""
Detection engine service.

Orchestrates the detection pipeline: sniffer -> parser -> matcher -> alert.
This is the main service that coordinates all components.
"""

import queue
import threading
import time
from collections import Counter
from collections.abc import Callable, Iterable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.logging import ids_logger
from app.database.session import get_session
from app.detection.behaviour import BehaviourDetector
from app.detection.models import Detection
from app.models.blocked_ip import BlockedIP
from app.models.signature import KIND_BEHAVIOUR, KIND_CONTENT, Signature
from app.response.config import response_settings_from
from app.response.policy import (
    Decision,
    ResponsePolicy,
    ResponseSettings,
    evidence_is_established,
)
from app.services.alert_log import AlertLog
from app.services.alert_manager import AlertManager
from app.services.matcher import MatchResult, SignatureMatcher
from app.services.parser import PacketParser, ParsedPacket
from app.services.sniffer import CapturedPacket, PacketSniffer
from app.utils.ip_utils import get_default_gateway, get_local_ips

_BATCH_SIZE = 50
_EXPIRY_CHECK_SECONDS = 30.0


def _utc_now() -> datetime:
    """Current UTC time without tzinfo, matching how SQLite stores datetimes."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _content_detection(signature: Signature, packet: ParsedPacket) -> Detection:
    """Describe a content rule match as a Detection, for the response policy."""
    return Detection(
        timestamp=packet.timestamp,
        detector="content_rule",
        rule=str(signature.name),
        category=signature.category,  # type: ignore[arg-type]
        severity=signature.severity.value,
        protocol=packet.protocol,
        src_ip=packet.source_ip,
        src_port=packet.source_port,
        dest_ip=packet.dest_ip,
        dest_port=packet.dest_port,
        attck_ids=tuple(signature.attck_ids or ()),
    )


class DetectionEngine:
    """
    Main detection engine that coordinates the IDS pipeline.

    Flow: Capture -> Parse -> Match -> Alert

    Packets from the sniffer thread are pushed onto a bounded queue and
    processed in batches by a dedicated writer thread.  This decouples
    the capture loop from the database writes, avoiding SQLite write
    contention under load.

    Attributes:
        sniffer: Packet capture service
        parser: Packet parsing service
        matcher: Signature matching service
        alert_manager: Alert generation service
        is_running: Whether detection is active
    """

    def __init__(
        self,
        sniffer: Optional[PacketSniffer] = None,
        parser: Optional[PacketParser] = None,
        matcher: Optional[SignatureMatcher] = None,
        alert_manager: Optional[AlertManager] = None,
    ):
        """
        Initialize the detection engine.

        Args:
            sniffer: Packet sniffer (default: new instance)
            parser: Packet parser (default: new instance)
            matcher: Signature matcher (default: new instance)
            alert_manager: Alert manager (default: new instance)
        """
        self.sniffer = sniffer or PacketSniffer()
        self.parser = parser or PacketParser()
        self.matcher = matcher or SignatureMatcher()
        self.alert_manager = alert_manager or AlertManager(alert_log=_configured_alert_log())

        self.is_running = False
        self._signatures: list[Signature] = []
        # Rows for the behaviour detectors that are switched on, by rule name
        self._behaviour_rows: dict[str, Signature] = {}
        self._signatures_lock = threading.Lock()
        self.behaviour = BehaviourDetector()
        self._stats = DetectionStats()
        self._session_factory: Callable[[], Session] = get_session
        # Blocks decided in the batch being written: (address, reason, whether
        # this engine created the record). UFW applies them once the batch,
        # with their records, is committed (see _write_batch).
        self._pending_blocks: list[tuple[str, str, bool]] = []

        # In-memory set of this machine's own IPs.  Packets whose source
        # IP matches a local address originate from this host and should
        # not trigger alerts — only *inbound* traffic from an attacker
        # (source machine) is relevant for detection.
        self._local_ips: set[str] = get_local_ips()

        # Automatic response. The sensor's own addresses and its gateway are
        # never blocked.
        gateway = get_default_gateway()
        self.response_policy = ResponsePolicy(
            response_settings_from(settings),
            protected_addresses=frozenset(self._local_ips | ({gateway} if gateway else set())),
        )
        self._response_decisions: Counter[str] = Counter()
        self.auto_block_failures = 0
        self._last_expiry_check = 0.0

        # In-memory blocked-IP set, kept in sync with the blocked_ips table
        # so the engine can tell a source is already blocked without a
        # database query per packet. Blocked sources are still inspected.
        # Guarded by _blocked_lock; reload_blocked_ips swaps in a fresh copy.
        self._blocked_ips: set[str] = set()
        self._blocked_lock = threading.Lock()

        # Bounded packet queue – decouples capture thread from DB writes
        self._packet_queue: queue.Queue = queue.Queue(maxsize=settings.MAX_PACKET_BUFFER)
        self._writer_thread: Optional[threading.Thread] = None
        self._writer_stop_event = threading.Event()
        # Start and stop run one at a time: two at once (a double-click)
        # could otherwise stop each other's threads.
        self._lifecycle_lock = threading.Lock()
        self.capture_error: Optional[str] = None
        # True while the queue is overflowing, so the warning is logged
        # once per burst of drops rather than once per packet.
        self._queue_full_warned = False

        ids_logger.info("DetectionEngine initialized")

    @classmethod
    def for_replay(cls) -> "DetectionEngine":
        """
        An engine for loading a recording into the database.

        It never blocks, whatever the settings say, because the recorded
        addresses may be real ones. It also doesn't use this machine's
        addresses to drop packets, because they describe the machine doing
        the replay, not the network that was recorded.
        """
        engine = cls()
        engine._local_ips = set()
        engine.response_policy = ResponsePolicy(ResponseSettings(enabled=False))
        return engine

    def load_signatures(self, db: Session) -> int:
        """
        Load the enabled content rules and behaviour detectors.

        Behaviour detector rows never reach the matcher: they have no
        pattern or ports, so it would treat each one as a rule matching every
        packet. They only choose which behaviour detectors report.

        Args:
            db: Database session

        Returns:
            int: Number of content rules loaded
        """
        enabled = db.query(Signature).filter(Signature.enabled).all()
        content = [s for s in enabled if s.kind == KIND_CONTENT]
        behaviour = {str(s.name): s for s in enabled if s.kind == KIND_BEHAVIOUR}
        with self._signatures_lock:
            self._signatures = content
            self._behaviour_rows = behaviour
            self.behaviour.set_enabled(behaviour)
            count = len(content)

        ids_logger.info(f"Loaded {count} content rules and {len(behaviour)} behaviour detectors")
        return count

    def reload_signatures(self) -> int:
        """
        Reload signatures from database.

        Returns:
            int: Number of signatures loaded
        """
        db = self._session_factory()
        try:
            return self.load_signatures(db)
        finally:
            db.close()

    def load_blocked_ips(self, db: Session) -> int:
        """
        Load blocked IP addresses from the database into an in-memory set.

        The capture thread consults this set to drop packets from blocked
        sources before they enter the detection pipeline, avoiding a DB
        round-trip per packet.

        Args:
            db: Database session

        Returns:
            int: Number of blocked IPs loaded
        """
        rows = db.query(BlockedIP).all()
        blocked = {row.ip_address for row in rows}  # type: ignore[union-attr]
        with self._blocked_lock:
            self._blocked_ips = blocked  # type: ignore
        count = len(blocked)
        ids_logger.info(f"Loaded {count} blocked IPs")
        return count

    def reload_blocked_ips(self) -> int:
        """
        Reload the blocked-IP set from the database.

        Called by the firewall routes after a block/unblock mutation so the
        capture thread picks up the change without a restart.  Matches the
        reload_signatures() pattern used for signature hot-reload.

        Returns:
            int: Number of blocked IPs loaded
        """
        db = self._session_factory()
        try:
            return self.load_blocked_ips(db)
        finally:
            db.close()

    def is_ip_blocked(self, ip: Optional[str]) -> bool:
        """
        Thread-safe membership test against the in-memory blocked-IP set.

        Args:
            ip: Source IP to check

        Returns:
            bool: True if the IP is currently in the blocked set
        """
        if not ip:
            return False
        with self._blocked_lock:
            return ip in self._blocked_ips

    def process_packet(self, captured: CapturedPacket, db: Session) -> list[MatchResult]:
        """
        Process a single captured packet through the detection pipeline.

        Args:
            captured: Raw captured packet
            db: Database session for storing alerts

        Returns:
            list: Content rule matches. Behaviour detections are stored as
            alerts but not returned.
        """
        # Blocked sources are inspected like any other. A firewall block
        # doesn't stop the sensor capturing their packets, and ignoring them
        # would only hide what a blocked attacker keeps trying.
        if self.is_ip_blocked(captured.source_ip):
            self._stats.packets_from_blocked_sources += 1

        parsed = self.parser.parse(captured)

        # Behaviour detection sees every packet, including this machine's
        # own: when the IDS runs on an attacked server, the server's replies
        # are half of every handshake, and its replies refusing a password
        # are how failed SSH logins are counted. A detection completed by one
        # of this machine's packets still names the remote attacker, so it is
        # judged by its source, not by the packet's.
        with self._signatures_lock:
            behaviour_detections = self.behaviour.inspect(parsed)
            behaviour_rows = self._behaviour_rows

        for detection in behaviour_detections:
            row = behaviour_rows.get(detection.rule)
            if row is None or detection.src_ip in self._local_ips:
                continue
            self._stats.alerts_generated += 1
            self.alert_manager.create_alert(
                db=db, signature=row, packet=parsed, detection=detection
            )
            self._respond(db, detection, established=evidence_is_established(detection))

        # Content rules only check traffic from other hosts.
        if captured.source_ip in self._local_ips:
            self._stats.packets_dropped_local += 1
            return []

        self._stats.packets_processed += 1

        with self._signatures_lock:
            matches = self.matcher.match_packet(parsed, self._signatures)

        for match in matches:
            if match.matched and match.signature:
                self._stats.alerts_generated += 1
                self.alert_manager.create_alert(db=db, signature=match.signature, packet=parsed)
                self._respond(
                    db,
                    _content_detection(match.signature, parsed),
                    established=self._was_established(parsed),
                )

        return matches

    # ------------------------------------------------------------------
    # Automatic response (docs/RESPONSE.md)
    # ------------------------------------------------------------------

    def _respond(self, db: Session, detection: Detection, established: bool) -> None:
        """Ask the response policy about a detection and apply a block if it says so."""
        now = time.monotonic()
        decision = self.response_policy.decide(
            detection,
            established=established,
            already_blocked=self.is_ip_blocked(detection.src_ip)
            or any(ip == detection.src_ip for ip, _, _ in self._pending_blocks),
            now=now,
        )
        self._response_decisions[decision.name] += 1
        if decision is not Decision.BLOCK:
            ids_logger.debug(
                f"No block for {detection.src_ip} ({detection.rule}): {decision.value}"
            )
            return
        if self._queue_block(db, detection.src_ip, f"Auto-block: {detection.rule}"):
            self.response_policy.record_block(now)

    def _queue_block(self, db: Session, ip: str, reason: str) -> bool:
        """
        Record a block with its expiry, in the current packet's transaction.

        UFW applies it only after the batch is committed (see _write_batch),
        so a firewall rule never exists without its record: a rule without a
        record would never expire and couldn't be removed from the dashboard.

        Returns:
            bool: Whether a block was queued
        """
        existing = db.query(BlockedIP).filter(BlockedIP.ip_address == ip).first()
        if existing is None:
            db.add(
                BlockedIP(
                    ip_address=ip,
                    reason=reason,
                    alert_count=1,
                    expires_at=_utc_now()
                    + timedelta(seconds=self.response_policy.settings.ttl_seconds),
                )
            )
            db.flush()
        self._pending_blocks.append((ip, reason, existing is None))
        return True

    def _enforce_block(self, ip: str, reason: str, created_record: bool) -> None:
        """
        Apply a committed block in UFW.

        If UFW refuses, the record is removed again, so the block list never
        claims a block that isn't in force.
        """
        from app.services import firewall as fw

        if settings.UFW_ENABLED and not fw.block_ip(ip):
            self.auto_block_failures += 1
            ids_logger.error(f"UFW could not block {ip}; block not kept ({reason})")
            if created_record:
                self._remove_block_record(ip)
            return
        with self._blocked_lock:
            self._blocked_ips.add(ip)
        ids_logger.warning(f"Blocked {ip}: {reason}")

    def _remove_block_record(self, ip: str) -> None:
        db = self._session_factory()
        try:
            db.query(BlockedIP).filter(BlockedIP.ip_address == ip).delete()
            db.commit()
        except SQLAlchemyError as e:
            db.rollback()
            # Expiry removes it later: unblocking an address UFW doesn't block succeeds.
            ids_logger.error(f"Could not remove the record of the failed block on {ip}: {e}")
        finally:
            db.close()

    def expire_blocks(self, db: Session) -> int:
        """
        Remove automatic blocks whose time is up, from UFW and the block list.

        A block whose UFW rule can't be removed is kept and counted as a
        failure, so the list keeps matching the firewall.

        Returns:
            int: Number of blocks removed
        """
        from app.services import firewall as fw

        due = db.query(BlockedIP).filter(BlockedIP.expires_at <= _utc_now()).all()
        removed = 0
        for block in due:
            ip = str(block.ip_address)
            if settings.UFW_ENABLED and not fw.unblock_ip(ip):
                self.auto_block_failures += 1
                ids_logger.error(f"UFW could not remove the expired block on {ip}")
                continue
            db.delete(block)
            with self._blocked_lock:
                self._blocked_ips.discard(ip)
            removed += 1
            ids_logger.info(f"Block on {ip} expired")
        db.flush()
        return removed

    def _expire_blocks_if_due(self) -> None:
        if time.monotonic() - self._last_expiry_check < _EXPIRY_CHECK_SECONDS:
            return
        self._last_expiry_check = time.monotonic()
        db = self._session_factory()
        try:
            self.expire_blocks(db)
            db.commit()
        except Exception as e:
            db.rollback()
            ids_logger.error(f"Expiring blocks failed: {e}")
        finally:
            db.close()

    def _was_established(self, packet: ParsedPacket) -> bool:
        """Whether a packet belongs to a TCP connection that completed its handshake."""
        if packet.protocol != "TCP" or packet.source_port is None or packet.dest_port is None:
            return False
        connection = self.behaviour.connections.get(
            (packet.source_ip, packet.source_port, packet.dest_ip, packet.dest_port)
        )
        return bool(connection and connection.was_established)

    # ------------------------------------------------------------------
    # Packet queue – writer thread
    # ------------------------------------------------------------------

    def _on_packet_captured(self, captured: CapturedPacket):
        """
        Sniffer callback – push packet onto the bounded queue.

        If the queue is full the packet is dropped and counted, because a
        dropped packet is traffic the IDS never inspected. A warning is
        logged once per burst of drops to avoid log spam.
        """
        if not self.is_running:
            return

        try:
            self._packet_queue.put(captured, block=False)
        except queue.Full:
            self._stats.packets_dropped_queue_full += 1
            if not self._queue_full_warned:
                self._queue_full_warned = True
                ids_logger.warning(
                    "Packet queue full - dropping packets without inspection "
                    f"(capacity {self._packet_queue.maxsize})"
                )
            return
        self._queue_full_warned = False

    def _writer_loop(self):
        """
        Background loop that drains the packet queue in batches and
        commits them in a single transaction to reduce SQLite lock
        contention.
        """
        while not self._writer_stop_event.is_set():
            self._expire_blocks_if_due()
            batch: list[CapturedPacket] = []

            # Wait for at least one packet (with a timeout so we can
            # check the stop flag periodically).
            try:
                captured = self._packet_queue.get(timeout=0.5)
                batch.append(captured)
            except queue.Empty:
                continue

            # Drain as many packets as are immediately available, up to
            # _BATCH_SIZE.
            while len(batch) < _BATCH_SIZE:
                try:
                    batch.append(self._packet_queue.get_nowait())
                except queue.Empty:
                    break

            self._write_batch(batch)

        # Drain remaining packets after stop signal.
        self._drain_queue()

    def _drain_queue(self):
        """Process any packets still in the queue after shutdown."""
        remaining = []
        while not self._packet_queue.empty():
            try:
                remaining.append(self._packet_queue.get_nowait())
            except queue.Empty:
                break

        if not remaining:
            return

        ids_logger.info(f"Draining {len(remaining)} remaining packets...")
        self._write_batch(remaining)

    def _write_batch(self, packets: Iterable[CapturedPacket]) -> None:
        """
        Process packets, store their alerts and blocks in one transaction,
        then apply the blocks in UFW.

        Each packet gets its own savepoint, so a packet that fails (say, the
        database is briefly locked) loses only its own work, blocks included,
        not the rest of the batch's. If the batch can't be committed, none of
        its blocks reach UFW.
        """
        self._pending_blocks = []
        committed = False
        db = self._session_factory()
        try:
            for captured in packets:
                blocks_before = len(self._pending_blocks)
                savepoint = db.begin_nested()
                try:
                    self.process_packet(captured, db)
                    savepoint.commit()
                except Exception as e:
                    savepoint.rollback()
                    del self._pending_blocks[blocks_before:]
                    ids_logger.error(f"Error processing packet: {e}")
            db.commit()
            committed = True
        except Exception as e:
            ids_logger.error(f"Batch commit error: {e}")
            db.rollback()
        finally:
            db.close()
        pending, self._pending_blocks = self._pending_blocks, []
        if committed:
            for ip, reason, created_record in pending:
                self._enforce_block(ip, reason, created_record)

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def start_detection(self) -> bool:
        """
        Start the detection engine.

        Loads signatures and begins packet capture.  The writer thread
        is started to consume packets from the queue.
        """
        with self._lifecycle_lock:
            if self.is_running:
                ids_logger.warning("Detection engine already running")
                return False

            # Each run starts with fresh behaviour state: connections and
            # windows from an earlier run describe traffic that is long gone.
            self.behaviour = BehaviourDetector()

            db = self._session_factory()
            try:
                sig_count = self.load_signatures(db)
                if sig_count == 0:
                    ids_logger.warning("No signatures loaded - detection may be ineffective")
                # Prime the in-memory blocked-IP set so that already-blocked
                # sources are filtered as soon as capture begins.
                self.load_blocked_ips(db)
            finally:
                db.close()

            self.is_running = True
            self.capture_error = None
            self._stats.start_time = datetime.now(timezone.utc)
            self._writer_stop_event.clear()

            # Start the background writer thread before capture so it is
            # ready to receive packets immediately.
            self._writer_thread = threading.Thread(
                target=self._writer_loop, daemon=True, name="packet-writer"
            )
            self._writer_thread.start()

            success = self.sniffer.start_async_capture(
                callback=self._on_packet_captured, on_failure=self._on_capture_failed
            )

            if success:
                ids_logger.info("Detection engine started")
                ids_logger.info(
                    f"Packet queue capacity: {settings.MAX_PACKET_BUFFER}, "
                    f"batch size: {_BATCH_SIZE}"
                )
            else:
                self.is_running = False
                self._signal_writer_stop()
                ids_logger.error("Failed to start detection engine")

            return success

    def stop_detection(self):
        """Stop the detection engine."""
        with self._lifecycle_lock:
            if not self.is_running:
                return

            ids_logger.info("Stopping detection engine...")
            self.sniffer.stop_capture()
            self.is_running = False
            self._signal_writer_stop()

            ids_logger.info(
                f"Detection stopped - Processed: {self._stats.packets_processed}, "
                f"Alerts: {self._stats.alerts_generated}"
            )

    def _on_capture_failed(self, reason: str) -> None:
        """
        Called when capture ends without being stopped.

        The engine stops too, so its status doesn't claim detection is running
        while nothing is inspected, and it can be started again.
        """
        with self._lifecycle_lock:
            self.capture_error = reason
            if not self.is_running:
                return
            # Report stopped only once the writer has finished its last batch.
            self._signal_writer_stop()
            self.is_running = False
        ids_logger.error(f"Detection stopped: capture failed ({reason})")

    def _signal_writer_stop(self):
        """Signal the writer thread to stop and wait for it."""
        self._writer_stop_event.set()
        if self._writer_thread is not None and self._writer_thread.is_alive():
            self._writer_thread.join(timeout=10)
            if self._writer_thread.is_alive():
                ids_logger.warning("Packet writer thread did not stop in time")

    def get_status(self) -> dict:
        """
        Get current detection engine status.

        Returns:
            dict: Status information
        """
        with self._signatures_lock:
            sig_count = len(self._signatures)

        return {
            "running": self.is_running,
            "capture_error": self.capture_error,
            "signatures_loaded": sig_count,
            "packets_processed": self._stats.packets_processed,
            "alerts_generated": self._stats.alerts_generated,
            "packets_from_blocked_sources": self._stats.packets_from_blocked_sources,
            "packets_dropped_local": self._stats.packets_dropped_local,
            "packets_dropped_queue_full": self._stats.packets_dropped_queue_full,
            "blocked_ips": len(self._blocked_ips),
            "start_time": (self._stats.start_time.isoformat() if self._stats.start_time else None),
            "uptime_seconds": self._stats.get_uptime_seconds(),
            "interface": self.sniffer.interface,
            "capture_filter": self.sniffer.filter,
            "queue_size": self._packet_queue.qsize(),
            "connections_tracked": len(self.behaviour.connections),
            "connection_evictions": self.behaviour.connections.evictions,
            "response_decisions": dict(self._response_decisions),
            "auto_block_failures": self.auto_block_failures,
            "alert_log_failures": (
                self.alert_manager.alert_log.failures if self.alert_manager.alert_log else 0
            ),
        }


def _configured_alert_log() -> Optional[AlertLog]:
    """The JSON Lines alert log from settings, or None if it is switched off."""
    return AlertLog(Path(settings.ALERT_LOG_FILE)) if settings.ALERT_LOG_FILE else None


class DetectionStats:
    """Statistics tracking for the detection engine."""

    def __init__(self):
        self.packets_processed: int = 0
        self.alerts_generated: int = 0
        self.packets_from_blocked_sources: int = 0
        self.packets_dropped_local: int = 0
        self.packets_dropped_queue_full: int = 0
        self.start_time: Optional[datetime] = None

    def get_uptime_seconds(self) -> float:
        """Get uptime in seconds."""
        if self.start_time is None:
            return 0.0
        delta = datetime.now(timezone.utc) - self.start_time
        return delta.total_seconds()

    def reset(self):
        """Reset all statistics."""
        self.packets_processed = 0
        self.alerts_generated = 0
        self.packets_from_blocked_sources = 0
        self.packets_dropped_local = 0
        self.packets_dropped_queue_full = 0
        self.start_time = None
