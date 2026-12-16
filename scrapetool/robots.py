"""robots.txt handling, following RFC 9309: 2xx is parsed, 4xx means 'no rules',
and a server error or an unreachable file means 'do not crawl'."""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Callable, Optional
from urllib.parse import urlparse
from urllib.robotparser import RobotFileParser


@dataclass
class RobotsResult:
    allowed: bool
    reason: str
    crawl_delay: Optional[float] = None


def agent_token(user_agent: str) -> str:
    """The product token robots.txt rules match against: 'my-bot/1.0 (+url)' -> 'my-bot'."""
    return user_agent.split()[0].split("/")[0] if user_agent.strip() else "*"


def _origin(url: str) -> str:
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}"


class RobotsCache:
    """`fetch(robots_url)` must return (status_code, text) or raise on a network error."""

    def __init__(self, fetch: Callable[[str], tuple], ttl: float = 3600.0,
                 clock: Callable[[], float] = time.monotonic, on_error: str = "disallow"):
        self._fetch, self._ttl, self._clock, self._on_error = fetch, ttl, clock, on_error
        self._cache: dict = {}

    def _load(self, origin: str):
        entry = self._cache.get(origin)
        if entry and self._clock() - entry[0] < self._ttl:
            return entry[1], entry[2]
        parser, note = RobotFileParser(), ""
        try:
            status, text = self._fetch(f"{origin}/robots.txt")
        except Exception as exc:  # network failure
            status, text, note = None, "", f"robots.txt could not be fetched ({exc})"
        if status is not None and 200 <= status < 300:
            parser.parse(text.splitlines())
            parser.modified()
        elif status is not None and 400 <= status < 500 and status != 429:
            parser.allow_all = True
            note = f"no robots.txt (HTTP {status}): everything is allowed"
        else:
            parser.disallow_all = True
            note = note or f"robots.txt unavailable (HTTP {status}): not crawling"
            if self._on_error == "allow":
                parser.disallow_all, parser.allow_all = False, True
        self._cache[origin] = (self._clock(), parser, note)
        return parser, note

    def check(self, url: str, user_agent: str) -> RobotsResult:
        parser, note = self._load(_origin(url))
        token = agent_token(user_agent)
        allowed = parser.can_fetch(token, url)
        delay = parser.crawl_delay(token)
        if note:
            reason = note
        else:
            reason = "allowed by robots.txt" if allowed else "disallowed by robots.txt"
        return RobotsResult(allowed, reason, float(delay) if delay is not None else None)
