"""Tests for slowing down password guessing."""

from app.core.login_throttle import LoginThrottle

ADDRESS = "203.0.113.7"


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def throttle(clock: Clock) -> LoginThrottle:
    return LoginThrottle(
        max_failures_per_account=3, max_failures_per_address=5, window_seconds=60, clock=clock
    )


class TestPerAccount:
    def test_allows_tries_below_the_limit(self):
        guard = throttle(Clock())
        for _ in range(2):
            guard.record_failure(ADDRESS, "admin")

        assert guard.retry_after(ADDRESS, "admin") is None

    def test_refuses_at_the_limit_until_the_window_passes(self):
        clock = Clock()
        guard = throttle(clock)
        for _ in range(3):
            guard.record_failure(ADDRESS, "admin")

        assert guard.retry_after(ADDRESS, "admin") == 60
        clock.now += 59
        assert guard.retry_after(ADDRESS, "admin") == 1
        clock.now += 1
        assert guard.retry_after(ADDRESS, "admin") is None

    def test_usernames_are_counted_without_case(self):
        guard = throttle(Clock())
        for name in ("admin", "Admin", "ADMIN"):
            guard.record_failure(ADDRESS, name)

        assert guard.retry_after(ADDRESS, "admin") is not None

    def test_other_addresses_may_still_try_the_account(self):
        guard = throttle(Clock())
        for _ in range(3):
            guard.record_failure(ADDRESS, "admin")

        assert guard.retry_after("198.51.100.1", "admin") is None

    def test_success_clears_the_account_count(self):
        guard = throttle(Clock())
        for _ in range(2):
            guard.record_failure(ADDRESS, "admin")
        guard.record_success(ADDRESS, "admin")
        guard.record_failure(ADDRESS, "admin")

        assert guard.retry_after(ADDRESS, "admin") is None


class TestPerAddress:
    def test_spraying_many_accounts_is_refused(self):
        guard = throttle(Clock())
        for name in ("a1", "a2", "a3", "a4", "a5"):
            guard.record_failure(ADDRESS, name)

        assert guard.retry_after(ADDRESS, "someone-else") is not None

    def test_success_doesnt_clear_the_address_count(self):
        guard = throttle(Clock())
        for name in ("a1", "a2", "a3", "a4", "a5"):
            guard.record_failure(ADDRESS, name)
        guard.record_success(ADDRESS, "a1")

        assert guard.retry_after(ADDRESS, "a1") is not None


class TestBounded:
    def test_forgets_the_oldest_clients_past_the_cap(self):
        guard = LoginThrottle(max_failures_per_account=1, max_keys=4, clock=Clock())
        guard.record_failure("10.0.0.1", "admin")
        for i in range(2, 6):
            guard.record_failure(f"10.0.0.{i}", "admin")

        assert guard.retry_after("10.0.0.1", "admin") is None
        assert guard.retry_after("10.0.0.5", "admin") is not None
