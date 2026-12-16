"""A pool of proxies with health tracking: failing proxies rest, then come back."""
from __future__ import annotations

import random
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Callable, Iterable, Optional, Union

from .proxy import ProxySpec, parse_proxy
from .transport import TransportError, request_once


class NoHealthyProxy(Exception):
    """Every proxy in the pool is resting after repeated failures."""


@dataclass
class CheckResult:
    proxy: str
    ok: bool
    status: Optional[int] = None
    elapsed_ms: Optional[float] = None
    error: Optional[str] = None


class _Entry:
    def __init__(self, spec: ProxySpec):
        self.spec = spec
        self.failures = 0          # consecutive failures
        self.trips = 0             # times the proxy was put to rest in a row
        self.rest_until = 0.0
        self.successes = 0
        self.total_failures = 0


class ProxyPool:
    """strategy: 'round_robin' (default) or 'random'.
    After `max_failures` failures in a row a proxy rests for `cooldown` seconds, doubling
    on every further trip (up to `max_cooldown`). One success resets it."""

    def __init__(self, proxies: Iterable[Union[str, ProxySpec]], strategy: str = "round_robin",
                 cooldown: float = 60.0, max_failures: int = 3, max_cooldown: float = 3600.0,
                 clock: Callable[[], float] = time.monotonic, rng: Optional[random.Random] = None):
        if strategy not in ("round_robin", "random"):
            raise ValueError("strategy must be 'round_robin' or 'random'")
        specs = [p if isinstance(p, ProxySpec) else parse_proxy(p) for p in proxies]
        if not specs:
            raise ValueError("a proxy pool needs at least one proxy")
        self._entries = [_Entry(s) for s in specs]
        self._by_key = {e.spec.key: e for e in self._entries}
        self.strategy, self.cooldown, self.max_failures = strategy, cooldown, max_failures
        self.max_cooldown = max_cooldown
        self._clock, self._rng = clock, rng or random.Random()
        self._cursor = 0
        self._lock = threading.Lock()

    @classmethod
    def from_file(cls, path: str, **kwargs) -> "ProxyPool":
        """One proxy per line; '#' starts a comment."""
        with open(path, encoding="utf-8") as fh:
            lines = (line.split("#", 1)[0].strip() for line in fh)
            return cls([line for line in lines if line], **kwargs)

    def __len__(self) -> int:
        return len(self._entries)

    def _healthy(self, now: float) -> list:
        return [e for e in self._entries if e.rest_until <= now]

    def healthy_count(self) -> int:
        with self._lock:
            return len(self._healthy(self._clock()))

    def next(self) -> ProxySpec:
        with self._lock:
            now = self._clock()
            healthy = self._healthy(now)
            if not healthy:
                soonest = min(e.rest_until for e in self._entries) - now
                raise NoHealthyProxy(f"all {len(self._entries)} proxies are resting (next one back in {soonest:.0f}s)")
            if self.strategy == "random":
                return self._rng.choice(healthy).spec
            for _ in range(len(self._entries)):
                entry = self._entries[self._cursor % len(self._entries)]
                self._cursor += 1
                if entry.rest_until <= now:
                    return entry.spec
            raise NoHealthyProxy("no healthy proxy")  # unreachable, kept for safety

    def report_success(self, spec: ProxySpec) -> None:
        with self._lock:
            entry = self._by_key.get(spec.key)
            if entry:
                entry.failures = entry.trips = 0
                entry.rest_until = 0.0
                entry.successes += 1

    def report_failure(self, spec: ProxySpec) -> None:
        with self._lock:
            entry = self._by_key.get(spec.key)
            if not entry:
                return
            entry.failures += 1
            entry.total_failures += 1
            if entry.failures >= self.max_failures:
                entry.trips += 1
                rest = min(self.cooldown * 2 ** (entry.trips - 1), self.max_cooldown)
                entry.rest_until = self._clock() + rest
                entry.failures = 0

    def stats(self) -> list:
        with self._lock:
            now = self._clock()
            return [{
                "proxy": e.spec.label,
                "healthy": e.rest_until <= now,
                "resting_for": round(max(0.0, e.rest_until - now), 1),
                "successes": e.successes,
                "failures": e.total_failures,
            } for e in self._entries]

    def check(self, url: str, timeout: float = 8.0, workers: int = 4, ctx=None) -> list:
        """Test every proxy with one request to `url`, update its health, return the results."""
        def one(entry: _Entry) -> CheckResult:
            try:
                raw = request_once(url, entry.spec, timeout=timeout, ctx=ctx)
            except TransportError as exc:
                self.report_failure(entry.spec)
                return CheckResult(entry.spec.label, False, error=str(exc))
            ok = raw.status != 407 and raw.status < 500
            (self.report_success if ok else self.report_failure)(entry.spec)
            return CheckResult(entry.spec.label, ok, raw.status, round(raw.elapsed * 1000, 1),
                               None if ok else f"HTTP {raw.status}")

        with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            return list(pool.map(one, list(self._entries)))
