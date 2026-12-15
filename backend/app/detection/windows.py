"""Bounded, time-windowed state shared by the behaviour detectors."""

from collections import OrderedDict
from collections.abc import Hashable

# Most keys (such as source addresses) any one structure tracks. Spoofed
# traffic can invent unlimited keys, so state must be capped.
DEFAULT_MAX_KEYS = 65_536


class SlidingDistinct:
    """
    For each key, the distinct items seen in the last N seconds.

    Each item is kept once, with the last time it was seen, so memory grows
    with the number of distinct items, not with packet rate: a flood of
    packets to one host costs one entry. Holds at most max_keys keys; when
    full, the least recently used key is evicted and counted in `evictions`.
    """

    def __init__(self, window_seconds: float, max_keys: int = DEFAULT_MAX_KEYS):
        self._window = window_seconds
        self._max_keys = max_keys
        # Per key: item -> last time seen, least recently seen first.
        self._keys: OrderedDict[Hashable, OrderedDict[Hashable, float]] = OrderedDict()
        self.evictions = 0

    def add(self, key: Hashable, timestamp: float, item: Hashable) -> int:
        """
        Record an item for a key and return how many distinct items the key
        has seen within the window ending at timestamp.
        """
        last_seen = self._keys.get(key)
        if last_seen is None:
            last_seen = OrderedDict()
            self._keys[key] = last_seen
            if len(self._keys) > self._max_keys:
                self._keys.popitem(last=False)
                self.evictions += 1
        self._keys.move_to_end(key)
        last_seen[item] = max(timestamp, last_seen.get(item, timestamp))
        last_seen.move_to_end(item)
        self._prune(last_seen, timestamp)
        return len(last_seen)

    def items(self, key: Hashable, now: float) -> set[Hashable]:
        """The distinct items a key has seen within the window ending at now."""
        last_seen = self._keys.get(key)
        if last_seen is None:
            return set()
        self._prune(last_seen, now)
        return set(last_seen)

    def tracked_entries(self, key: Hashable) -> int:
        """How many items are held for a key, expired ones not yet pruned included."""
        return len(self._keys.get(key, ()))

    def _prune(self, last_seen: OrderedDict[Hashable, float], now: float) -> None:
        while last_seen:
            oldest_item, oldest_time = next(iter(last_seen.items()))
            if oldest_time >= now - self._window:
                return
            del last_seen[oldest_item]


class Cooldown:
    """
    Remembers when each key last fired, so one incident raises one alert.

    Holds at most max_keys keys, forgetting the least recently fired first.
    """

    def __init__(self, seconds: float, max_keys: int = DEFAULT_MAX_KEYS):
        self._seconds = seconds
        self._max_keys = max_keys
        self._last_fired: OrderedDict[Hashable, float] = OrderedDict()

    def ready(self, key: Hashable, now: float) -> bool:
        """Whether the key may fire at time now."""
        last = self._last_fired.get(key)
        return last is None or now - last >= self._seconds

    def start(self, key: Hashable, now: float) -> None:
        """Record that the key fired at time now."""
        self._last_fired[key] = now
        self._last_fired.move_to_end(key)
        if len(self._last_fired) > self._max_keys:
            self._last_fired.popitem(last=False)
