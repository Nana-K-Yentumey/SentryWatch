"""Tests for starting and stopping the live detection engine."""

import threading
import time

import pytest
from sqlalchemy.orm import Session

from app.database.init_db import sync_behaviour_detectors
from app.services.detector import DetectionEngine
from app.services.sniffer import PacketSniffer
from tests.conftest import sessions_on_test_database
from tests.test_services.fake_capture import FakeCaptures

WAIT_SECONDS = 5


@pytest.fixture
def captures() -> FakeCaptures:
    return FakeCaptures()


@pytest.fixture
def engine(db_session: Session, captures: FakeCaptures, monkeypatch) -> DetectionEngine:
    sync_behaviour_detectors(db_session)
    db_session.flush()
    sniffer = PacketSniffer(interface="eth0", capture_filter="ip", async_sniffer=captures)
    monkeypatch.setattr(sniffer, "verify_setup", lambda: (True, "ok"))
    detector = DetectionEngine(sniffer=sniffer)
    detector._session_factory = sessions_on_test_database(db_session)
    detector._local_ips = {"127.0.0.1"}
    yield detector
    detector.stop_detection()


def wait_until(condition) -> bool:
    deadline = time.monotonic() + WAIT_SECONDS
    while not condition():
        if time.monotonic() > deadline:
            return False
        time.sleep(0.01)
    return True


class TestCaptureFailure:
    def test_capture_failure_stops_the_engine_and_says_why(self, engine, captures):
        engine.start_detection()

        captures.built[0].fail(OSError("Network is down"))

        assert wait_until(lambda: not engine.is_running)
        assert engine.get_status()["capture_error"] == "Network is down"
        assert not engine._writer_thread.is_alive()

    def test_engine_can_start_again_after_capture_failed(self, engine, captures):
        engine.start_detection()
        captures.built[0].fail(OSError("Network is down"))
        wait_until(lambda: not engine.is_running)

        assert engine.start_detection()
        assert engine.is_running
        assert engine.get_status()["capture_error"] is None


class TestConcurrentStarts:
    def test_two_starts_at_once_leave_one_running_engine(self, engine, captures, monkeypatch):
        # Loading signatures takes long enough for a second request to arrive.
        load = engine.load_signatures

        def slow_load(db):
            time.sleep(0.2)
            return load(db)

        monkeypatch.setattr(engine, "load_signatures", slow_load)
        results: list[bool] = []
        barrier = threading.Barrier(2)

        def start() -> None:
            barrier.wait()
            results.append(engine.start_detection())

        threads = [threading.Thread(target=start) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(WAIT_SECONDS)

        assert sorted(results) == [False, True]
        assert engine.is_running
        assert engine.sniffer.is_running
        assert engine._writer_thread.is_alive()
        assert len(captures.built) == 1

    def test_stop_then_start_runs_one_capture(self, engine, captures):
        engine.start_detection()
        engine.stop_detection()

        assert engine.start_detection()

        assert [c.running for c in captures.built] == [False, True]
