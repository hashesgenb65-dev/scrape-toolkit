"""Command-line interface: fetch, robots, proxy-check, inspect."""
from __future__ import annotations

import argparse
import json
import sys
from typing import Optional

from . import __version__
from .client import FetchError, PoliteClient, RobotsDisallowed
from .pool import ProxyPool
from .proxy import parse_proxy

DEFAULT_CHECK_URL = "https://example.com/"


def positive_float(value: str) -> float:
    n = float(value)
    if n <= 0:
        raise argparse.ArgumentTypeError("must be greater than 0")
    return n


def non_negative_float(value: str) -> float:
    n = float(value)
    if n < 0:
        raise argparse.ArgumentTypeError("must not be negative")
    return n


def non_negative_int(value: str) -> int:
    n = int(value)
    if n < 0:
        raise argparse.ArgumentTypeError("must not be negative")
    return n


def positive_int(value: str) -> int:
    n = int(value)
    if n < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return n


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="scrapetool",
        description="Polite web scraping, proxy pools and anti-bot defence helpers.")
    p.add_argument("--version", action="version", version=f"scrapetool {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    f = sub.add_parser("fetch", help="fetch a URL politely (robots.txt, rate limit, retries)")
    f.add_argument("url")
    f.add_argument("--proxy", action="append", default=[], metavar="PROXY", help="proxy to use (repeatable)")
    f.add_argument("--proxy-file", help="file with one proxy per line")
    f.add_argument("--strategy", choices=("round_robin", "random"), default="round_robin")
    f.add_argument("--delay", type=non_negative_float, default=1.0, help="seconds between requests to one host (default 1)")
    f.add_argument("--retries", type=non_negative_int, default=3, help="retries on 429, 5xx and network errors (default 3)")
    f.add_argument("--timeout", type=positive_float, default=15.0, help="seconds per request (default 15)")
    f.add_argument("--user-agent", help="User-Agent to send; include a contact URL or email")
    f.add_argument("--cache-dir", help="cache successful pages in this directory")
    f.add_argument("--cache-ttl", type=positive_float, default=3600.0, help="cache lifetime in seconds (default 3600)")
    f.add_argument("--cafile", help="extra CA bundle to trust")
    f.add_argument("--headers", action="store_true", help="print the status line and response headers to stderr")
    f.add_argument("-o", "--output", help="write the body to this file instead of stdout")

    r = sub.add_parser("robots", help="check whether robots.txt allows a URL")
    r.add_argument("url")
    r.add_argument("--user-agent", help="User-Agent to check (default: this tool's)")
    r.add_argument("--timeout", type=positive_float, default=15.0)

    c = sub.add_parser("proxy-check", help="test proxies for reachability and latency")
    c.add_argument("proxies", nargs="*", metavar="PROXY")
    c.add_argument("--file", help="file with one proxy per line")
    c.add_argument("--url", default=DEFAULT_CHECK_URL, help=f"URL to request through each proxy (default {DEFAULT_CHECK_URL})")
    c.add_argument("--timeout", type=positive_float, default=8.0)
    c.add_argument("--workers", type=positive_int, default=4)
    c.add_argument("--json", action="store_true")

    i = sub.add_parser("inspect", help="run a local server that shows what your client looks like to a website")
    i.add_argument("--host", default="127.0.0.1")
    i.add_argument("--port", type=int, default=8080)
    return p


def _load_pool(proxies: list, path: Optional[str], **kwargs) -> Optional[ProxyPool]:
    items = list(proxies)
    if path:
        with open(path, encoding="utf-8") as fh:
            lines = (line.split("#", 1)[0].strip() for line in fh)
            items.extend(line for line in lines if line)
    if not items:
        return None
    return ProxyPool(items, **kwargs)


def cmd_fetch(args) -> int:
    try:
        pool = _load_pool(args.proxy, args.proxy_file, strategy=args.strategy)
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    client = PoliteClient(user_agent=args.user_agent, delay=args.delay, retries=args.retries, timeout=args.timeout,
                          proxies=pool, cafile=args.cafile, cache_dir=args.cache_dir, cache_ttl=args.cache_ttl)
    try:
        resp = client.get(args.url)
    except RobotsDisallowed as exc:
        print(f"blocked by robots.txt: {exc}", file=sys.stderr)
        return 2
    except FetchError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.headers:
        print(f"HTTP {resp.status}" + (" (cached)" if resp.from_cache else "") + (f" via {resp.proxy}" if resp.proxy else ""), file=sys.stderr)
        for name, value in resp.headers.items():
            print(f"{name}: {value}", file=sys.stderr)
    if args.output:
        with open(args.output, "wb") as fh:
            fh.write(resp.body)
    else:
        sys.stdout.write(resp.text)
    return 0 if resp.ok else 1


def cmd_robots(args) -> int:
    client = PoliteClient(user_agent=args.user_agent, timeout=args.timeout)
    result = client.check_robots(args.url)
    print(f"{'ALLOWED' if result.allowed else 'DISALLOWED'}: {result.reason}")
    if result.crawl_delay is not None:
        print(f"Crawl-delay: {result.crawl_delay:g}s")
    return 0 if result.allowed else 1


def cmd_proxy_check(args) -> int:
    try:
        pool = _load_pool(args.proxies, args.file)
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if pool is None:
        print("error: give at least one proxy, or --file", file=sys.stderr)
        return 2
    results = pool.check(args.url, timeout=args.timeout, workers=args.workers)
    if args.json:
        print(json.dumps([r.__dict__ for r in results], indent=2))
    else:
        width = max(len(r.proxy) for r in results)
        for r in results:
            detail = f"{r.elapsed_ms} ms (HTTP {r.status})" if r.ok else (r.error or "failed")
            print(f"{'[ OK ]' if r.ok else '[FAIL]'} {r.proxy.ljust(width)}  {detail}")
        print(f"\n{sum(1 for r in results if r.ok)}/{len(results)} proxies working")
    return 0 if any(r.ok for r in results) else 1


def cmd_inspect(args) -> int:
    from .inspect_server import make_server
    server = make_server(args.host, args.port)
    host, port = server.server_address[:2]
    print(f"Serving on http://{host}:{port}/ (Ctrl+C to stop).")
    print(f"Try:  python -m scrapetool fetch http://{host}:{port}/")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print()
    finally:
        server.server_close()
    return 0


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return {"fetch": cmd_fetch, "robots": cmd_robots, "proxy-check": cmd_proxy_check, "inspect": cmd_inspect}[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
