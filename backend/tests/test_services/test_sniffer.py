"""Tests for starting, stopping and losing background capture."""

import threading

import pytest

from app.services.sniffer import PacketSniffer
from tests.test_services.fake_capture import FakeCaptures

WAIT_SECONDS = 5


@pytest.fixture
def captures() -> FakeCaptures:
    return FakeCaptures()


@pytest.fixture
def sniffer(captures: FakeCaptures, monkeypatch: pytest.MonkeyPatch) -> PacketSniffer:
    packet_sniffer = PacketSniffer(interface="eth0", capture_filter="ip", async_sniffer=captures)
    monkeypatch.setattr(packet_sniffer, "verify_setup", lambda: (True, "ok"))
    return packet_sniffer


def failure_recorder():
    reasons: list[str] = []
    reported = threading.Event()

    def on_failure(reason: str) -> None:
        reasons.append(reason)
        reported.set()

    return reasons, reported, on_failure


class TestStartAndStop:
    def test_stop_ends_the_capture(self, sniffer, captures):
        sniffer.start_async_capture(callback=lambda p: None)

        sniffer.stop_capture()

        assert captures.built[0].stopped
        assert not captures.built[0].thread.is_alive()
        assert not sniffer.is_running

    def test_stop_then_start_leaves_only_the_new_capture_running(self, sniffer, captures):
        sniffer.start_async_capture(callback=lambda p: None)
        sniffer.stop_capture()

        assert sniffer.start_async_capture(callback=lambda p: None)

        old, new = captures.built
        assert not old.thread.is_alive()
        assert new.running
        assert sniffer.is_running

    def test_start_while_running_is_refused(self, sniffer, captures):
        sniffer.start_async_capture(callback=lambda p: None)

        assert not sniffer.start_async_capture(callback=lambda p: None)
        assert len(captures.built) == 1

    def test_capture_that_dies_at_start_is_not_running(self, monkeypatch):
        captures = FakeCaptures(fail_at_start=PermissionError("Operation not permitted"))
        packet_sniffer = PacketSniffer(interface="eth0", async_sniffer=captures)
        monkeypatch.setattr(packet_sniffer, "verify_setup", lambda: (True, "ok"))

        assert not packet_sniffer.start_async_capture(callback=lambda p: None)
        assert not packet_sniffer.is_running

    def test_failed_setup_starts_nothing(self, sniffer, captures, monkeypatch):
        monkeypatch.setattr(sniffer, "verify_setup", lambda: (False, "no CAP_NET_RAW"))

        assert not sniffer.start_async_capture(callback=lambda p: None)
        assert captures.built == []


class TestCaptureFailure:
    def test_capture_that_fails_reports_why(self, sniffer, captures):
        reasons, reported, on_failure = failure_recorder()
        sniffer.start_async_capture(callback=lambda p: None, on_failure=on_failure)

        captures.built[0].fail(OSError("Network is down"))

        assert reported.wait(WAIT_SECONDS)
        assert reasons == ["Network is down"]
        assert not sniffer.is_running

    def test_stopping_on_purpose_reports_no_failure(self, sniffer, captures):
        reasons, reported, on_failure = failure_recorder()
        sniffer.start_async_capture(callback=lambda p: None, on_failure=on_failure)

        sniffer.stop_capture()
        captures.built[0].thread.join(WAIT_SECONDS)

        assert not reported.wait(0.2)
        assert reasons == []

    def test_can_start_again_after_a_failure(self, sniffer, captures):
        reasons, reported, on_failure = failure_recorder()
        sniffer.start_async_capture(callback=lambda p: None, on_failure=on_failure)
        captures.built[0].fail(OSError("Network is down"))
        reported.wait(WAIT_SECONDS)

        assert sniffer.start_async_capture(callback=lambda p: None)
        assert sniffer.is_running
