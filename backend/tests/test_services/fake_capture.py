"""A stand-in for Scapy's AsyncSniffer, for testing capture start, stop and failure."""

import threading
from typing import Optional

from scapy.error import Scapy_Exception


class FakeCapture:
    """
    Runs in a background thread until stopped or made to fail.

    Like AsyncSniffer, it exposes running, thread and exception, can only be
    stopped while running, and records a failure in exception.
    """

    def __init__(self, fail_at_start: Optional[Exception] = None, **kwargs):
        self.kwargs = kwargs
        self.running = False
        self.exception: Optional[Exception] = None
        self.thread: Optional[threading.Thread] = None
        self.stopped = False
        self._fail_at_start = fail_at_start
        self._end = threading.Event()

    def start(self) -> None:
        def run() -> None:
            if self._fail_at_start is not None:
                self.exception = self._fail_at_start
                return
            self.running = True
            self._end.wait()
            self.running = False

        self.thread = threading.Thread(target=run, daemon=True)
        self.thread.start()

    def stop(self, join: bool = True) -> None:
        if not self.running:
            raise Scapy_Exception("Not running ! (check .running attr)")
        self.stopped = True
        self._end.set()
        if join and self.thread is not None:
            self.thread.join()

    def fail(self, error: Exception) -> None:
        """End the capture as an interface going down would."""
        self.exception = error
        self._end.set()
        if self.thread is not None:
            self.thread.join()


class FakeCaptures:
    """Builds FakeCaptures and keeps every one it built, in order."""

    def __init__(self, fail_at_start: Optional[Exception] = None):
        self.built: list[FakeCapture] = []
        self._fail_at_start = fail_at_start

    def __call__(self, **kwargs) -> FakeCapture:
        capture = FakeCapture(fail_at_start=self._fail_at_start, **kwargs)
        self.built.append(capture)
        return capture
