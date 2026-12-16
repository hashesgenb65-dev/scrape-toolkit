import json

import pytest

from scrapetool import Shield
from scrapetool.inspect_server import make_server

BROWSER = {
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Accept-Encoding": "gzip, deflate, br",
    "Sec-Fetch-Mode": "navigate",
}


def shield(ft, **kw):
    return Shield(clock=ft.clock, **kw)


# ------------------------------------------------------------------ scoring
def test_a_normal_browser_scores_zero(ft):
    v = shield(ft).evaluate("1.1.1.1", "GET", "/", BROWSER)
    assert (v.score, v.action, v.reasons) == (0, "allow", [])


def test_http_library_defaults_are_slowed(ft):
    headers = {"User-Agent": "python-requests/2.31", "Accept": "*/*", "Accept-Encoding": "gzip"}
    v = shield(ft).evaluate("1.1.1.1", "GET", "/", headers)
    assert v.action == "slow" and v.score == 60
    assert any("HTTP library" in r for r in v.reasons)


def test_a_bare_request_is_slowed_and_explained(ft):
    v = shield(ft).evaluate("1.1.1.1", "GET", "/", {})
    assert v.action == "slow" and "missing User-Agent header" in v.reasons


def test_headless_browsers_are_blocked(ft):
    headers = dict(BROWSER, **{"User-Agent": "Mozilla/5.0 HeadlessChrome/120.0"})
    del headers["Sec-Fetch-Mode"]
    assert shield(ft).evaluate("1.1.1.1", "GET", "/", headers).action == "block"


def test_browser_agent_without_sec_fetch_headers_is_flagged(ft):
    headers = dict(BROWSER)
    del headers["Sec-Fetch-Mode"]
    v = shield(ft).evaluate("1.1.1.1", "GET", "/", headers)
    assert v.score == 20 and "browser User-Agent but no Sec-Fetch headers" in v.reasons


def test_header_names_are_case_insensitive(ft):
    lowered = {k.lower(): v for k, v in BROWSER.items()}
    assert shield(ft).evaluate("1.1.1.1", "GET", "/", lowered).score == 0


def test_allowed_agents_skip_the_header_checks(ft):
    v = shield(ft, allow_agents=("MyMonitor",)).evaluate("1.1.1.1", "GET", "/", {"User-Agent": "MyMonitor/1.0"})
    assert v.score == 0


def test_probing_sensitive_paths(ft):
    s = shield(ft)
    assert s.evaluate("1.1.1.1", "GET", "/.env", BROWSER).action == "slow"
    assert s.evaluate("1.1.1.2", "GET", "/WP-LOGIN.PHP", {"User-Agent": "python-requests/2"}).action == "block"
    assert s.evaluate("1.1.1.3", "GET", "/blog/post", BROWSER).score == 0


# --------------------------------------------------------------- rate limit
def test_rate_limit_slows_then_blocks(ft):
    s = shield(ft, rate_limit=3)
    actions = [s.evaluate("1.1.1.1", "GET", "/", BROWSER).action for _ in range(8)]
    assert actions[:3] == ["allow"] * 3
    assert actions[3:6] == ["slow"] * 3 and actions[6:] == ["block"] * 2


def test_rate_window_slides(ft):
    s = shield(ft, rate_limit=2, rate_window=10)
    for _ in range(4):
        s.evaluate("1.1.1.1", "GET", "/", BROWSER)
    ft.now += 11
    assert s.evaluate("1.1.1.1", "GET", "/", BROWSER).action == "allow"


def test_each_ip_is_counted_separately(ft):
    s = shield(ft, rate_limit=1)
    s.evaluate("1.1.1.1", "GET", "/", BROWSER)
    s.evaluate("1.1.1.1", "GET", "/", BROWSER)
    assert s.evaluate("2.2.2.2", "GET", "/", BROWSER).action == "allow"


def test_tracked_ips_are_bounded(ft):
    s = shield(ft, max_tracked_ips=50)
    for i in range(200):
        s.evaluate(f"10.0.0.{i}", "GET", "/", BROWSER)
    assert len(s._hits) <= 51


# ----------------------------------------------------------------- honeypot
def test_honeypot_bans_the_ip_until_the_ban_expires(ft):
    s = shield(ft, ban_seconds=100)
    trap = s.evaluate("9.9.9.9", "GET", "/_trap/page", BROWSER)
    assert trap.action == "block" and trap.score == 100
    again = s.evaluate("9.9.9.9", "GET", "/", BROWSER)
    assert again.action == "block" and "previously" in again.reasons[0]
    assert s.evaluate("8.8.8.8", "GET", "/", BROWSER).action == "allow"
    ft.now += 101
    assert s.evaluate("9.9.9.9", "GET", "/", BROWSER).action == "allow"


def test_verdict_to_dict(ft):
    assert shield(ft).evaluate("1.1.1.1", "GET", "/", {}).to_dict()["action"] == "slow"


# --------------------------------------------------------------------- WSGI
def call(app, ip="1.1.1.1", path="/", headers=None, **environ):
    env = {"REQUEST_METHOD": "GET", "PATH_INFO": path, "REMOTE_ADDR": ip}
    for name, value in (BROWSER if headers is None else headers).items():
        env["HTTP_" + name.upper().replace("-", "_")] = value
    env.update(environ)
    captured = {}

    def start_response(status, response_headers):
        captured["status"], captured["headers"] = status, dict(response_headers)

    body = b"".join(app(env, start_response))
    return captured["status"], captured["headers"], body, env


def hello(environ, start_response):
    start_response("200 OK", [("Content-Type", "text/plain")])
    return [b"hello"]


def test_wsgi_passes_normal_traffic_and_records_the_verdict(ft):
    status, _, body, env = call(shield(ft).wsgi(hello))
    assert status == "200 OK" and body == b"hello" and env["scrapetool.verdict"].action == "allow"


def test_wsgi_answers_429_and_403(ft):
    app = shield(ft).wsgi(hello, retry_after=45)
    status, headers, _, _ = call(app, headers={})
    assert status.startswith("429") and headers["Retry-After"] == "45"
    status, _, body, _ = call(app, path="/_trap/x")
    assert status.startswith("403") and body == b"Forbidden"


def test_wsgi_observe_only_never_blocks(ft):
    app = shield(ft).wsgi(hello, observe_only=True)
    status, _, body, env = call(app, path="/_trap/x")
    assert status == "200 OK" and body == b"hello" and env["scrapetool.verdict"].action == "block"


def test_forwarded_for_is_only_used_when_trusted(ft):
    # trusted: the banned address is the forwarded client, not the proxy in front of the site
    app = shield(ft).wsgi(hello, trust_forwarded_for=True)
    call(app, ip="10.0.0.1", path="/_trap/x", HTTP_X_FORWARDED_FOR="5.5.5.5, 10.0.0.1")
    assert call(app, ip="10.0.0.9", HTTP_X_FORWARDED_FOR="5.5.5.5")[0].startswith("403")
    assert call(app, ip="10.0.0.1")[0] == "200 OK"

    # untrusted: a forged header is ignored and the connecting address is what counts
    app = shield(ft).wsgi(hello)
    call(app, ip="10.0.0.1", path="/_trap/x", HTTP_X_FORWARDED_FOR="5.5.5.5")
    assert call(app, ip="10.0.0.9", HTTP_X_FORWARDED_FOR="5.5.5.5")[0] == "200 OK"
    assert call(app, ip="10.0.0.1")[0].startswith("403")


# ---------------------------------------------------------------- inspector
def test_inspect_server_shows_headers_in_order_and_the_score(ft):
    import threading
    import urllib.request

    server = make_server("127.0.0.1", 0)
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    try:
        port = server.server_address[1]
        req = urllib.request.Request(f"http://127.0.0.1:{port}/check?x=1", headers={"X-First": "1", "X-Second": "2"})
        data = json.load(urllib.request.urlopen(req, timeout=3))
    finally:
        server.shutdown()
        server.server_close()
    names = [n for n, _ in data["headers"]]
    assert names.index("X-First") < names.index("X-Second")
    assert data["path"] == "/check?x=1" and data["client_ip"] == "127.0.0.1"
    assert data["bot_score"] > 0 and any("HTTP library" in r for r in data["reasons"])
