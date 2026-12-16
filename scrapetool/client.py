"""PoliteClient: robots.txt, per-host rate limiting, retries with backoff, caching and proxies."""
from __future__ import annotations

import hashlib
import json
import random
import ssl
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import urljoin, urlparse

from . import __version__
from .pool import NoHealthyProxy, ProxyPool
from .proxy import ProxySpec
from .robots import RobotsCache, RobotsResult
from .throttle import Throttle
from .transport import DEFAULT_MAX_BYTES, TransportError, request_once

DEFAULT_USER_AGENT = f"scrape-toolkit/{__version__} (+https://github.com/hashesgenb65-dev/scrape-toolkit)"
RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


class FetchError(Exception):
    """The page could not be fetched (network failure, no proxy available, too many redirects...)."""


class RobotsDisallowed(FetchError):
    """robots.txt does not allow this URL for this client."""


@dataclass
class Response:
    url: str
    status: int
    headers: dict = field(default_factory=dict)   # lower-cased names
    body: bytes = b""
    elapsed: float = 0.0
    proxy: Optional[str] = None
    from_cache: bool = False

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    @property
    def text(self) -> str:
        charset = "utf-8"
        for part in self.headers.get("content-type", "").split(";")[1:]:
            name, _, value = part.strip().partition("=")
            if name.lower() == "charset" and value:
                charset = value.strip("\"' ")
        try:
            return self.body.decode(charset, "replace")
        except LookupError:
            return self.body.decode("utf-8", "replace")

    def json(self):
        return json.loads(self.text)


def parse_retry_after(value: str, now: Optional[datetime] = None) -> Optional[float]:
    """Seconds from a Retry-After header: either a number or an HTTP date."""
    value = (value or "").strip()
    if not value:
        return None
    if value.isdigit():
        return float(value)
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return max(0.0, (when - (now or datetime.now(timezone.utc))).total_seconds())


class PoliteClient:
    """A scraping client that behaves like a considerate visitor.

    * identifies itself honestly (set `user_agent` to something with a contact URL)
    * obeys robots.txt, including Crawl-delay (API-only switch: `respect_robots=False`)
    * spaces requests to the same host (`delay`, plus `jitter`)
    * retries 429/5xx and network errors with exponential backoff, honouring Retry-After
    * optionally caches successful pages on disk
    * optionally rotates through a ProxyPool

    `get()` returns a Response for any HTTP status (check `.ok`), and raises FetchError
    when no response could be obtained at all."""

    def __init__(self, user_agent: Optional[str] = None, delay: float = 1.0, jitter: float = 0.25,
                 timeout: float = 15.0, retries: int = 3, backoff: float = 1.0,
                 max_retry_after: float = 60.0, respect_robots: bool = True, robots_ttl: float = 3600.0,
                 proxies=None, cafile: Optional[str] = None, cache_dir: Optional[str] = None,
                 cache_ttl: float = 3600.0, max_bytes: int = DEFAULT_MAX_BYTES, max_redirects: int = 5,
                 follow_redirects: bool = True, accept_language: str = "en-US,en;q=0.9",
                 sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic,
                 wall: Callable[[], float] = time.time, rng: Callable[[], float] = random.random):
        self.user_agent = user_agent or DEFAULT_USER_AGENT
        self.timeout, self.retries, self.backoff = timeout, max(0, retries), backoff
        self.jitter, self.max_retry_after = jitter, max_retry_after
        self.respect_robots, self.max_bytes = respect_robots, max_bytes
        self.max_redirects, self.follow_redirects = max_redirects, follow_redirects
        self.accept_language = accept_language
        self.cache_dir = Path(cache_dir) if cache_dir else None
        self.cache_ttl = cache_ttl
        self._sleep, self._wall, self._rng = sleep, wall, rng
        self._ctx = ssl.create_default_context(cafile=cafile)
        self.throttle = Throttle(delay, jitter, clock, sleep, rng)
        self.robots = RobotsCache(self._robots_fetch, robots_ttl, clock)
        if proxies is None or isinstance(proxies, ProxyPool):
            self.pool = proxies
        else:
            self.pool = ProxyPool(proxies)

    # ------------------------------------------------------------- helpers
    def _headers(self, extra: Optional[dict] = None) -> dict:
        headers = {
            "User-Agent": self.user_agent,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": self.accept_language,
        }
        for name, value in (extra or {}).items():
            for existing in [k for k in headers if k.lower() == name.lower()]:
                del headers[existing]
            headers[name] = value
        return headers

    def _pick_proxy(self) -> Optional[ProxySpec]:
        if self.pool is None:
            return None
        try:
            return self.pool.next()
        except NoHealthyProxy as exc:
            raise FetchError(str(exc)) from None

    def _backoff_wait(self, attempt: int) -> float:
        wait = self.backoff * (2 ** attempt) * (1 + self.jitter * self._rng())
        return min(wait, self.max_retry_after)

    # -------------------------------------------------------------- robots
    def _robots_fetch(self, robots_url: str) -> tuple:
        url, errors, redirects = robots_url, 0, 0
        attempts = self.retries + 1 if self.pool else 1   # with a pool, try other proxies
        while True:
            spec = self._pick_proxy()
            try:
                raw = request_once(url, spec, self._headers(), self.timeout, self._ctx, 512 * 1024)
            except TransportError:
                if spec:
                    self.pool.report_failure(spec)
                errors += 1
                if errors >= attempts:
                    raise
                continue
            if spec:
                self.pool.report_success(spec)
            if raw.status in REDIRECT_STATUSES and raw.headers.get("location"):
                redirects += 1
                if redirects > 5:
                    return 500, ""  # too many redirects: treated as unavailable
                url = urljoin(url, raw.headers["location"])
                continue
            return raw.status, raw.body.decode("utf-8", "replace")

    def check_robots(self, url: str) -> RobotsResult:
        if not self.respect_robots:
            return RobotsResult(True, "robots.txt not checked")
        return self.robots.check(url, self.user_agent)

    # --------------------------------------------------------------- cache
    def _cache_paths(self, url: str) -> tuple:
        digest = hashlib.sha256(url.encode()).hexdigest()
        return self.cache_dir / f"{digest}.json", self.cache_dir / f"{digest}.bin"

    def _cache_get(self, url: str) -> Optional[Response]:
        if self.cache_dir is None:
            return None
        meta_path, body_path = self._cache_paths(url)
        try:
            meta = json.loads(meta_path.read_text())
            body = body_path.read_bytes()
        except (OSError, ValueError):
            return None
        if self._wall() - meta.get("fetched_at", 0) > self.cache_ttl:
            return None
        return Response(meta["url"], meta["status"], meta["headers"], body, 0.0, None, True)

    def _cache_put(self, url: str, resp: Response) -> None:
        if self.cache_dir is None or resp.status != 200:
            return
        if "no-store" in resp.headers.get("cache-control", "").lower():
            return
        try:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            meta_path, body_path = self._cache_paths(url)
            body_path.write_bytes(resp.body)
            meta_path.write_text(json.dumps({"url": resp.url, "status": resp.status,
                                             "headers": resp.headers, "fetched_at": self._wall()}))
        except OSError:
            pass  # a cache that cannot be written must never break a fetch

    # ----------------------------------------------------------------- get
    def get(self, url: str, headers: Optional[dict] = None) -> Response:
        cached = self._cache_get(url)
        if cached is not None:
            return cached
        current, hops = url, 0
        while True:
            resp = self._fetch_with_retries(current, headers)
            location = resp.headers.get("location")
            if self.follow_redirects and resp.status in REDIRECT_STATUSES and location:
                hops += 1
                if hops > self.max_redirects:
                    raise FetchError(f"too many redirects (more than {self.max_redirects})")
                current = urljoin(current, location)
                continue
            break
        self._cache_put(url, resp)
        return resp

    def _fetch_with_retries(self, url: str, headers: Optional[dict]) -> Response:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise FetchError(f"invalid URL: {url}")
        robots = self.check_robots(url)
        if not robots.allowed:
            raise RobotsDisallowed(f"{url}: {robots.reason}")
        min_delay = robots.crawl_delay if self.respect_robots else None
        attempts = self.retries + 1
        last_error = ""
        for attempt in range(attempts):
            spec = self._pick_proxy()
            self.throttle.wait(parsed.netloc.lower(), min_delay)
            wait = self._backoff_wait(attempt)
            try:
                raw = request_once(url, spec, self._headers(headers), self.timeout, self._ctx, self.max_bytes)
            except TransportError as exc:
                if spec:
                    self.pool.report_failure(spec)
                last_error = str(exc)
            else:
                if spec:
                    (self.pool.report_failure if raw.status == 407 else self.pool.report_success)(spec)
                resp = Response(raw.url, raw.status, raw.headers, raw.body, raw.elapsed,
                                spec.label if spec else None)
                if raw.status not in RETRY_STATUSES or attempt == attempts - 1:
                    return resp
                advised = parse_retry_after(raw.headers.get("retry-after", ""))
                if advised is not None:
                    wait = min(advised, self.max_retry_after)
            if attempt < attempts - 1:
                self._sleep(wait)
        raise FetchError(f"{url}: {last_error} (after {attempts} attempts)")
