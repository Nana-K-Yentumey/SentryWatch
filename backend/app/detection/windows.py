"""Bounded, time-windowed state shared by the behaviour detectors."""

from collections import Counter, OrderedDict, deque
from collections.abc import Hashable
from dataclasses import dataclass, field

# Most keys (such as source addresses) any one structure tracks. Spoofed
# traffic can invent unlimited keys, so state must be capped.
DEFAULT_MAX_KEYS = 65_536


@dataclass
class _KeyWindow:
    entries: deque[tuple[float, Hashable]] = field(default_factory=deque)
    counts: Counter[Hashable] = field(default_factory=Counter)


class SlidingDistinct:
    """
    For each key, the distinct items seen in the last N seconds.

    Holds at most max_keys keys; when full, the least recently used key is
    evicted and counted in `evictions`.
    """

    def __init__(self, window_seconds: float, max_keys: int = DEFAULT_MAX_KEYS):
        self._window = window_seconds
        self._max_keys = max_keys
        self._keys: OrderedDict[Hashable, _KeyWindow] = OrderedDict()
        self.evictions = 0

    def add(self, key: Hashable, timestamp: float, item: Hashable) -> int:
        """
        Record an item for a key and return how many distinct items the key
        has seen within the window ending at timestamp.
        """
        window = self._keys.get(key)
        if window is None:
            window = _KeyWindow()
            self._keys[key] = window
            if len(self._keys) > self._max_keys:
                self._keys.popitem(last=False)
                self.evictions += 1
        self._keys.move_to_end(key)
        window.entries.append((timestamp, item))
        window.counts[item] += 1
        self._prune(window, timestamp)
        return len(window.counts)

    def items(self, key: Hashable, now: float) -> set[Hashable]:
        """The distinct items a key has seen within the window ending at now."""
        window = self._keys.get(key)
        if window is None:
            return set()
        self._prune(window, now)
        return set(window.counts)

    def _prune(self, window: _KeyWindow, now: float) -> None:
        while window.entries and window.entries[0][0] < now - self._window:
            _, item = window.entries.popleft()
            window.counts[item] -= 1
            if window.counts[item] == 0:
                del window.counts[item]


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
