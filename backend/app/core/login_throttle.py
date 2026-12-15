"""
Slowing down password guessing against the login endpoint.

Failed logins are counted per client address and username, so one account
can't be guessed at quickly, and per client address alone, so one address
can't spray a few passwords across many accounts. Once a count reaches its
limit, that client gets no more tries until its oldest failure is older
than the window. Counts live in memory: they reset when the API restarts,
and each API process keeps its own.
"""

import time
from collections import OrderedDict, deque
from collections.abc import Callable, Hashable
from typing import Optional

DEFAULT_MAX_FAILURES_PER_ACCOUNT = 5
DEFAULT_MAX_FAILURES_PER_ADDRESS = 20
DEFAULT_WINDOW_SECONDS = 15 * 60
# Spoofed or many distinct addresses can't grow the table without limit.
DEFAULT_MAX_KEYS = 10_000


class LoginThrottle:
    """Counts recent failed logins and says when a client must wait."""

    def __init__(
        self,
        max_failures_per_account: int = DEFAULT_MAX_FAILURES_PER_ACCOUNT,
        max_failures_per_address: int = DEFAULT_MAX_FAILURES_PER_ADDRESS,
        window_seconds: float = DEFAULT_WINDOW_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        max_keys: int = DEFAULT_MAX_KEYS,
    ):
        self._limits = {"account": max_failures_per_account, "address": max_failures_per_address}
        self._window = window_seconds
        self._clock = clock
        self._max_keys = max_keys
        self._failures: OrderedDict[Hashable, deque[float]] = OrderedDict()

    def retry_after(self, address: str, username: str) -> Optional[int]:
        """
        Seconds this client must wait before trying again, or None if it may try now.

        Args:
            address: The client's address
            username: The username it is trying
        """
        now = self._clock()
        waits = [
            self._wait(key, limit, now) for key, limit in self._keys_and_limits(address, username)
        ]
        longest = max((w for w in waits if w is not None), default=None)
        return None if longest is None else max(1, int(longest + 0.999))

    def record_failure(self, address: str, username: str) -> None:
        """Count a failed login."""
        now = self._clock()
        for key, _ in self._keys_and_limits(address, username):
            failures = self._failures.get(key)
            if failures is None:
                failures = self._failures[key] = deque()
                if len(self._failures) > self._max_keys:
                    self._failures.popitem(last=False)
            self._failures.move_to_end(key)
            failures.append(now)
            self._prune(failures, now)

    def record_success(self, address: str, username: str) -> None:
        """Forget this account's failures from this address after a successful login."""
        self._failures.pop(("account", address, username.lower()), None)

    def _keys_and_limits(self, address: str, username: str) -> list[tuple[Hashable, int]]:
        return [
            (("account", address, username.lower()), self._limits["account"]),
            (("address", address), self._limits["address"]),
        ]

    def _wait(self, key: Hashable, limit: int, now: float) -> Optional[float]:
        failures = self._failures.get(key)
        if failures is None:
            return None
        self._prune(failures, now)
        if len(failures) < limit:
            return None
        return failures[-limit] + self._window - now

    def _prune(self, failures: deque[float], now: float) -> None:
        while failures and failures[0] <= now - self._window:
            failures.popleft()
