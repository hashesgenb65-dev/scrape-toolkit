"""Per-host request spacing. Thread-safe: concurrent callers queue up for their slot."""
from __future__ import annotations

import random
import threading
import time
from typing import Callable, Optional


class Throttle:
    """Guarantees at least `delay` seconds (plus up to `jitter` x delay of randomness)
    between requests to the same host."""

    def __init__(self, delay: float = 1.0, jitter: float = 0.25,
                 clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep,
                 rng: Callable[[], float] = random.random):
        self.delay = max(0.0, delay)
        self.jitter = max(0.0, jitter)
        self._clock, self._sleep, self._rng = clock, sleep, rng
        self._next: dict = {}
        self._lock = threading.Lock()

    def wait(self, host: str, min_delay: Optional[float] = None) -> float:
        """Block until a request to `host` is allowed. Returns the seconds waited."""
        delay = max(self.delay, min_delay or 0.0)
        with self._lock:
            now = self._clock()
            slot = max(now, self._next.get(host, 0.0))
            self._next[host] = slot + delay * (1 + self.jitter * self._rng())
        wait = slot - now
        if wait > 0:
            self._sleep(wait)
        return max(0.0, wait)
