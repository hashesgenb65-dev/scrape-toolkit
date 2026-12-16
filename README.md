# scrape-toolkit

A small Python toolkit for web scraping, proxies and anti-bot defence, in one repository and with **no dependencies** (standard library only, Python 3.10+).

- **Polite scraping client**: obeys `robots.txt`, spaces out requests, retries with backoff, caches pages.
- **Proxy support and a proxy pool**: HTTP, SOCKS4/4a and SOCKS5/5h, with authentication, rotation and health tracking.
- **Anti-bot defence for sites you run**: request scoring, rate limiting and a honeypot trap, as WSGI middleware.
- **Inspector**: a local server that shows exactly what your HTTP client looks like to a website.

It is built for legitimate scraping (your own sites, public data, sites that allow it) and for defending your own services. See [What this is not](#what-this-is-not).

## Quick start

No installation: run it from the repository folder.

```bash
git clone https://github.com/hashesgenb65-dev/scrape-toolkit
cd scrape-toolkit

python3 -m scrapetool fetch https://example.com/            # polite fetch
python3 -m scrapetool robots https://example.com/some/page  # is it allowed?
python3 -m scrapetool proxy-check --file proxies.txt        # which proxies work?
python3 -m scrapetool inspect                               # see what your client sends
```

## Polite scraping client

```python
from scrapetool import PoliteClient, ProxyPool, RobotsDisallowed, FetchError

client = PoliteClient(
    user_agent="my-research-bot/1.0 (+https://example.com/bot; me@example.com)",
    delay=2.0,                                   # seconds between requests to one host
    cache_dir=".scrape-cache",                   # optional on-disk cache
    proxies=ProxyPool(["socks5h://user:pass@proxy1:1080", "http://proxy2:8080"]),  # optional
)

try:
    resp = client.get("https://example.com/page")
except RobotsDisallowed as exc:
    print("not allowed:", exc)
except FetchError as exc:
    print("could not fetch:", exc)
else:
    if resp.ok:
        print(resp.status, len(resp.text))
```

What it does for you:

| Behaviour | Details |
|---|---|
| Identifies itself | Default `User-Agent` is `scrape-toolkit/<version> (+repo URL)`. Set your own with a contact URL or email. |
| Obeys `robots.txt` | Follows RFC 9309: a normal file is parsed, a 4xx means "no rules", and a server error or unreachable file means "do not crawl". `Crawl-delay` is honoured. |
| Rate limits per host | `delay` seconds (default 1) plus up to 25% random jitter, thread-safe. |
| Retries | On 429, 500, 502, 503, 504 and network errors, with exponential backoff. `Retry-After` is honoured (capped at 60 s). |
| Redirects | Followed up to 5 hops; `robots.txt` is checked again on every hop. |
| Safety limits | Timeout per request (15 s), response size cap (5 MB), gzip handled safely. |
| Cache | Optional disk cache for successful pages, with a time limit; respects `Cache-Control: no-store`. |

`get()` returns a `Response` for any HTTP status (check `resp.ok`, `resp.status`, `resp.text`, `resp.json()`), and raises `FetchError` only when no response could be obtained.

## Proxies

Accepted forms: `host:port` (treated as HTTP) or `scheme://[user:pass@]host[:port]` with scheme `http`, `socks5`, `socks5h`, `socks4` or `socks4a`. Credentials are never printed or logged.

```python
from scrapetool import ProxyPool

pool = ProxyPool.from_file("proxies.txt", strategy="round_robin")   # or "random"
pool.check("https://example.com/")       # test every proxy, update its health
print(pool.stats())
```

A proxy that fails 3 times in a row rests for 60 seconds, then comes back; repeated trips double the rest time (up to an hour). One success resets it. If every proxy is resting, `NoHealthyProxy` is raised (the client reports it as a `FetchError`).

`socks5h://` and `socks4a://` let the proxy resolve hostnames; `socks5://` and `socks4://` resolve on your machine first.

```bash
python3 -m scrapetool proxy-check 127.0.0.1:8080 socks5h://127.0.0.1:9050 --url https://example.com/
```

For deeper proxy checks (IP, header and DNS leaks, TLS interception), see [net-diagnostics](https://github.com/hashesgenb65-dev/net-diagnostics).

## Anti-bot defence

`Shield` scores each request using simple, explainable signals and answers `allow`, `slow` (HTTP 429 with `Retry-After`) or `block` (HTTP 403).

| Signal | Score |
|---|---|
| Missing `User-Agent` | +40 |
| Known HTTP library or command-line tool in `User-Agent` | +35 |
| Headless or automated browser in `User-Agent` | +50 |
| Browser `User-Agent` without `Sec-Fetch-*` headers | +20 |
| Missing `Accept-Language` | +15 |
| `Accept: */*` only / missing `Accept-Encoding` | +10 each |
| Request rate above the limit (default 60 per minute) | +50 (+80 above twice the limit) |
| Probing sensitive paths (`/.env`, `/.git`, `/wp-login.php`, ...) | +60 |
| Requesting a **honeypot** URL | 100, and the IP is banned for an hour |

Scores of 40 and above are slowed, 70 and above are blocked. Every verdict lists its reasons.

```python
from wsgiref.simple_server import make_server
from scrapetool import Shield

def app(environ, start_response):
    start_response("200 OK", [("Content-Type", "text/plain")])
    return [b"hello"]

shield = Shield(rate_limit=60, honeypot_prefixes=("/_trap/",))
make_server("", 8000, shield.wsgi(app, observe_only=True)).serve_forever()
```

Start with `observe_only=True`: nothing is blocked, and the verdict is available as `environ["scrapetool.verdict"]` so you can log it and check for false positives before enforcing.

**Honeypot.** Add a link that humans never see and polite crawlers are told to avoid:

```html
<a href="/_trap/offers" style="display:none" rel="nofollow" tabindex="-1" aria-hidden="true">offers</a>
```
```
# robots.txt
User-agent: *
Disallow: /_trap/
```
A client that follows the hidden link ignores both your page and your `robots.txt`.

You can also call `shield.evaluate(ip, method, path, headers)` directly from any framework.

Limits you should know about:
- These are heuristics. They catch clients left on their default settings and crude bots, not careful ones, and an unusual real browser can score high. Check the reasons before you enforce.
- It is a rate limiter and an early filter, not a security boundary.
- Do not trust the `User-Agent` of search engine crawlers; verify them with reverse DNS instead.
- Only set `trust_forwarded_for=True` behind a proxy you control that sets `X-Forwarded-For`, otherwise clients can forge their address.

## Inspector

```bash
python3 -m scrapetool inspect                              # terminal 1
python3 -m scrapetool fetch http://127.0.0.1:8080/         # terminal 2
curl -s http://127.0.0.1:8080/                             # compare with curl
```

The inspector replies with the request headers in the order they arrived, plus the `Shield` score and reasons. For example, plain `curl` scores 70 (blocked) because of its default `User-Agent`, `Accept: */*` and missing `Accept-Language` and `Accept-Encoding` headers, while this toolkit's client, which identifies itself and sends the standard headers, scores 0. Use it to check what your own scraper sends.

## Command reference

| Command | What it does | Exit code |
|---|---|---|
| `fetch URL` | Polite fetch. Options: `--proxy`, `--proxy-file`, `--strategy`, `--delay`, `--retries`, `--timeout`, `--user-agent`, `--cache-dir`, `--cache-ttl`, `--cafile`, `--headers`, `-o FILE` | 0 on 2xx, 1 on another status, 2 on errors or a `robots.txt` block |
| `robots URL` | Checks `robots.txt` for a URL and shows any `Crawl-delay` | 0 allowed, 1 disallowed |
| `proxy-check [PROXY ...]` | Requests a URL through each proxy and reports latency. Options: `--file`, `--url`, `--timeout`, `--workers`, `--json` | 0 if any proxy works, 1 if none, 2 on bad input |
| `inspect` | Runs the local inspector. Options: `--host`, `--port` | |

## What this is not

This toolkit does not solve CAPTCHAs, spoof browser fingerprints, rotate identities to evade blocks, or ignore `robots.txt` from the command line. If a site tells you to stop, stop. Check a site's terms of service and the laws that apply to you before you scrape it, and ask for permission when you can.

## Tests

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
pytest -q
```

106 tests run fully offline against local test servers (a scriptable website, HTTP and SOCKS proxies, and TLS servers with throwaway certificates). The few HTTPS tests need the `openssl` command and are skipped without it.

## Layout

```
scrapetool/
  client.py          PoliteClient: robots, rate limit, retries, redirects, cache, proxies
  robots.py          robots.txt cache following RFC 9309
  throttle.py        per-host request spacing
  proxy.py           HTTP CONNECT, SOCKS4/4a, SOCKS5/5h tunnels
  pool.py            ProxyPool with health tracking and checks
  transport.py       one HTTP GET, direct or through a proxy
  defense.py         Shield: scoring, rate limiting, honeypot, WSGI middleware
  inspect_server.py  the local inspector
  cli.py             command-line interface
tests/               offline tests and local test servers
```

## License

MIT, see [LICENSE](LICENSE).
