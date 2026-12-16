"""Anti-bot defence for sites you run: score requests, rate-limit, and trap crawlers.

Heuristics only. They reduce abusive traffic, they are not a security boundary, and a
human with an unusual browser can trip them, so start in 'observe' mode and look at the
reasons before you block anyone."""
from __future__ import annotations

import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Callable, Optional

AUTOMATION_AGENTS = (
    "python-requests", "python-urllib", "python-httpx", "aiohttp", "curl/", "wget/", "scrapy",
    "go-http-client", "okhttp", "libwww-perl", "java/", "apache-httpclient", "node-fetch",
    "axios/", "undici", "headlesschrome", "phantomjs", "selenium", "puppeteer", "playwright",
)
PROBE_PATHS = ("/.env", "/.git", "/wp-login.php", "/wp-admin", "/xmlrpc.php", "/phpmyadmin",
               "/cgi-bin/", "/.aws", "/id_rsa", "/server-status")


@dataclass
class Verdict:
    score: int
    action: str                      # "allow", "slow" (answer 429) or "block" (answer 403)
    reasons: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"score": self.score, "action": self.action, "reasons": list(self.reasons)}


class Shield:
    """evaluate() returns a Verdict. Signals and their weights:

    missing User-Agent +40 | known automation User-Agent +35 | headless browser +50 |
    missing Accept-Language +15 | Accept: */* only +10 | missing Accept-Encoding +10 |
    browser User-Agent without Sec-Fetch headers +20 | request rate above the limit +50
    (+80 above twice the limit) | probing for sensitive paths +60.
    Requesting a honeypot URL scores 100 and bans the IP for `ban_seconds`."""

    def __init__(self, rate_limit: int = 60, rate_window: float = 60.0, slow_score: int = 40,
                 block_score: int = 70, honeypot_prefixes: tuple = ("/_trap/",),
                 ban_seconds: float = 3600.0, probe_paths: tuple = PROBE_PATHS,
                 allow_agents: tuple = (), max_tracked_ips: int = 10000,
                 clock: Callable[[], float] = time.monotonic):
        self.rate_limit, self.rate_window = rate_limit, rate_window
        self.slow_score, self.block_score = slow_score, block_score
        self.honeypot_prefixes, self.ban_seconds = tuple(honeypot_prefixes), ban_seconds
        self.probe_paths = tuple(p.lower() for p in probe_paths)
        self.allow_agents = tuple(a.lower() for a in allow_agents)
        self.max_tracked_ips = max_tracked_ips
        self._clock = clock
        self._hits: "OrderedDict[str, deque]" = OrderedDict()
        self._banned: dict = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------ internals
    def _record_hit(self, ip: str, now: float) -> int:
        hits = self._hits.get(ip)
        if hits is None:
            hits = self._hits[ip] = deque()
            if len(self._hits) > self.max_tracked_ips:
                self._hits.popitem(last=False)
        else:
            self._hits.move_to_end(ip)
        hits.append(now)
        while hits and now - hits[0] > self.rate_window:
            hits.popleft()
        return len(hits)

    def _verdict(self, score: int, reasons: list) -> Verdict:
        score = min(100, score)
        action = "block" if score >= self.block_score else "slow" if score >= self.slow_score else "allow"
        return Verdict(score, action, reasons)

    # ------------------------------------------------------------------ API
    def evaluate(self, ip: str, method: str, path: str, headers: dict) -> Verdict:
        h = {str(k).lower(): str(v) for k, v in headers.items()}
        now = self._clock()
        lower_path = path.lower()
        with self._lock:
            if self._banned.get(ip, 0) > now:
                return Verdict(100, "block", ["IP previously requested a honeypot URL"])
            if any(path.startswith(prefix) for prefix in self.honeypot_prefixes):
                self._banned[ip] = now + self.ban_seconds
                return Verdict(100, "block", ["requested a honeypot URL that only crawlers follow"])
            count = self._record_hit(ip, now)

        score, reasons = 0, []
        agent = h.get("user-agent", "")
        agent_lower = agent.lower()
        trusted = any(a in agent_lower for a in self.allow_agents) if agent else False
        if not agent:
            score += 40
            reasons.append("missing User-Agent header")
        elif not trusted:
            if any(t in agent_lower for t in ("headlesschrome", "phantomjs", "selenium", "puppeteer", "playwright")):
                score += 50
                reasons.append("User-Agent identifies a headless or automated browser")
            elif any(t in agent_lower for t in AUTOMATION_AGENTS):
                score += 35
                reasons.append("User-Agent identifies an HTTP library or command-line tool")
            if "mozilla/" in agent_lower and not any(k.startswith("sec-fetch-") for k in h) and "sec-ch-ua" not in h:
                score += 20
                reasons.append("browser User-Agent but no Sec-Fetch headers")
        if not trusted:
            if "accept-language" not in h:
                score += 15
                reasons.append("missing Accept-Language header")
            if h.get("accept", "").strip() == "*/*":
                score += 10
                reasons.append("generic Accept: */* header")
            if "accept-encoding" not in h:
                score += 10
                reasons.append("missing Accept-Encoding header")
        if count > self.rate_limit * 2:
            score += 80
            reasons.append(f"very high request rate ({count} requests in {self.rate_window:g}s)")
        elif count > self.rate_limit:
            score += 50
            reasons.append(f"request rate above {self.rate_limit} per {self.rate_window:g}s")
        if any(lower_path.startswith(p) or p.rstrip("/") in lower_path for p in self.probe_paths):
            score += 60
            reasons.append("probing for sensitive paths")
        return self._verdict(score, reasons)

    def wsgi(self, app, trust_forwarded_for: bool = False, retry_after: int = 30, observe_only: bool = False):
        """WSGI middleware. Only set trust_forwarded_for when a proxy you control sets
        X-Forwarded-For; otherwise clients can forge it. observe_only never blocks: it adds
        the verdict to environ['scrapetool.verdict'] so you can log it first."""
        def middleware(environ, start_response):
            ip = environ.get("REMOTE_ADDR", "")
            if trust_forwarded_for:
                forwarded = environ.get("HTTP_X_FORWARDED_FOR", "").split(",")[0].strip()
                ip = forwarded or ip
            headers = {k[5:].replace("_", "-").lower(): v for k, v in environ.items() if k.startswith("HTTP_")}
            verdict = self.evaluate(ip, environ.get("REQUEST_METHOD", "GET"), environ.get("PATH_INFO", "/"), headers)
            environ["scrapetool.verdict"] = verdict
            if not observe_only and verdict.action == "block":
                start_response("403 Forbidden", [("Content-Type", "text/plain"), ("Content-Length", "9")])
                return [b"Forbidden"]
            if not observe_only and verdict.action == "slow":
                start_response("429 Too Many Requests", [("Content-Type", "text/plain"),
                                                         ("Retry-After", str(retry_after)), ("Content-Length", "17")])
                return [b"Too Many Requests"]
            return app(environ, start_response)
        return middleware
