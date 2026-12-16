import shutil

import pytest

from scrapetool import FetchError, PoliteClient, ProxyPool, RobotsDisallowed
from scrapetool.client import parse_retry_after

from .servers import HttpProxy, Site, SocksProxy, make_cert

needs_openssl = pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl not installed")


def make_client(ft, **kw):
    kw.setdefault("delay", 0.0)
    kw.setdefault("jitter", 0.0)
    kw.setdefault("timeout", 3.0)
    return PoliteClient(sleep=ft.sleep, clock=ft.clock, wall=ft.wall, rng=lambda: 0.0, **kw)


# ------------------------------------------------------------ the basics
def test_get_returns_the_body(site, ft):
    resp = make_client(ft).get(site.url("/hello"))
    assert resp.ok and resp.status == 200 and resp.text == "page /hello" and not resp.from_cache


def test_requests_identify_the_client_honestly(site, ft):
    make_client(ft).get(site.url("/hello"))
    headers = site.headers_of("/hello")[0]
    assert headers["user-agent"].startswith("scrape-toolkit/") and "github.com" in headers["user-agent"]
    assert headers["accept-language"].startswith("en") and headers["accept-encoding"] == "gzip"


def test_custom_user_agent_and_extra_headers(site, ft):
    make_client(ft, user_agent="my-bot/2.0 (+mailto:me@example.test)").get(site.url("/h"), headers={"x-extra": "1", "ACCEPT": "text/plain"})
    headers = site.headers_of("/h")[0]
    assert headers["user-agent"] == "my-bot/2.0 (+mailto:me@example.test)"
    assert headers["x-extra"] == "1" and headers["accept"] == "text/plain"


def test_json_and_charset(site, ft):
    site.script["/j"] = [(200, {"Content-Type": "application/json"}, b'{"a": 1}')]
    site.script["/l"] = [(200, {"Content-Type": "text/plain; charset=latin-1"}, "caf\xe9".encode("latin-1"))]
    client = make_client(ft)
    assert client.get(site.url("/j")).json() == {"a": 1}
    assert client.get(site.url("/l")).text == "caf\xe9"


def test_gzip_responses_are_decoded(site, ft):
    site.gzip_paths.add("/zip")
    resp = make_client(ft).get(site.url("/zip"))
    assert resp.text == "compressed page" and "content-encoding" not in resp.headers


def test_oversized_responses_are_refused(site, ft):
    with pytest.raises(FetchError, match="too large"):
        make_client(ft, max_bytes=1000, retries=0).get(site.url("/big"))


def test_invalid_urls_are_rejected(ft):
    for bad in ("ftp://x.test/", "not a url", "http://"):
        with pytest.raises(FetchError, match="invalid URL"):
            make_client(ft).get(bad)


# ----------------------------------------------------------------- robots
def test_disallowed_urls_are_never_requested(site, ft):
    with pytest.raises(RobotsDisallowed, match="disallowed by robots.txt"):
        make_client(ft).get(site.url("/private/secret"))
    assert site.count("/private/secret") == 0 and site.count("/robots.txt") == 1


def test_robots_is_fetched_once_per_host(site, ft):
    client = make_client(ft)
    client.get(site.url("/a"))
    client.get(site.url("/b"))
    assert site.count("/robots.txt") == 1


def test_missing_robots_means_allowed(site, ft):
    site.robots_status = 404
    assert make_client(ft).get(site.url("/private/x")).ok


def test_broken_robots_means_do_not_crawl(site, ft):
    site.robots_status = 503
    with pytest.raises(RobotsDisallowed, match="unavailable"):
        make_client(ft).get(site.url("/a"))


def test_unreachable_host_is_reported_through_robots(closed_port, ft):
    with pytest.raises(RobotsDisallowed, match="could not be fetched"):
        make_client(ft).get(f"http://127.0.0.1:{closed_port}/")


def test_respect_robots_false_skips_robots_entirely(site, ft):
    resp = make_client(ft, respect_robots=False).get(site.url("/private/x"))
    assert resp.ok and site.count("/robots.txt") == 0


def test_crawl_delay_slows_requests_down(site, ft):
    site.robots = "User-agent: *\nCrawl-delay: 5\n"
    client = make_client(ft, delay=1.0)
    client.get(site.url("/a"))
    client.get(site.url("/b"))
    assert ft.sleeps == [5.0]


def test_delay_between_requests_to_the_same_host(site, ft):
    client = make_client(ft, delay=1.0)
    for path in ("/a", "/b", "/c"):
        client.get(site.url(path))
    assert ft.sleeps == [1.0, 1.0]


# ---------------------------------------------------------------- retries
def test_retries_a_503_and_then_succeeds(site, ft):
    site.script["/flaky"] = [(503, {}, b"busy"), (200, {}, b"ok")]
    resp = make_client(ft).get(site.url("/flaky"))
    assert resp.status == 200 and site.count("/flaky") == 2 and ft.sleeps == [1.0]


def test_backoff_doubles(site, ft):
    site.script["/flaky"] = [(503, {}, b""), (502, {}, b""), (500, {}, b""), (200, {}, b"ok")]
    assert make_client(ft, retries=3).get(site.url("/flaky")).ok
    assert ft.sleeps == [1.0, 2.0, 4.0]


def test_retry_after_is_honoured_and_capped(site, ft):
    site.script["/a"] = [(429, {"Retry-After": "7"}, b""), (200, {}, b"ok")]
    site.script["/b"] = [(429, {"Retry-After": "500"}, b""), (200, {}, b"ok")]
    client = make_client(ft)
    client.get(site.url("/a"))
    client.get(site.url("/b"))
    assert ft.sleeps == [7.0, 60.0]


def test_gives_up_and_returns_the_last_response(site, ft):
    site.script["/down"] = [(503, {}, b"still down")]
    resp = make_client(ft, retries=2).get(site.url("/down"))
    assert resp.status == 503 and not resp.ok and site.count("/down") == 3


def test_client_errors_are_not_retried(site, ft):
    site.script["/gone"] = [(404, {}, b"nope")]
    assert make_client(ft).get(site.url("/gone")).status == 404
    assert site.count("/gone") == 1 and ft.sleeps == []


def test_network_errors_raise_after_the_retries(site, closed_port, ft):
    with pytest.raises(FetchError, match=r"refused.*after 2 attempts"):
        make_client(ft, retries=1, respect_robots=False).get(f"http://127.0.0.1:{closed_port}/")
    assert ft.sleeps == [1.0]


def test_zero_retries_means_one_attempt(site, ft):
    site.script["/x"] = [(503, {}, b"")]
    assert make_client(ft, retries=0).get(site.url("/x")).status == 503 and site.count("/x") == 1


def test_parse_retry_after():
    assert parse_retry_after("12") == 12.0
    assert parse_retry_after("") is None and parse_retry_after("soon") is None
    from datetime import datetime, timezone
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    assert parse_retry_after("Thu, 01 Jan 2026 00:01:00 GMT", now) == 60.0
    assert parse_retry_after("Wed, 31 Dec 2025 00:00:00 GMT", now) == 0.0


# -------------------------------------------------------------- redirects
def test_redirects_are_followed(site, ft):
    site.script["/old"] = [(301, {"Location": "/new"}, b"")]
    resp = make_client(ft).get(site.url("/old"))
    assert resp.text == "page /new" and resp.url.endswith("/new")


def test_redirect_loops_are_stopped(site, ft):
    site.script["/loop"] = [(302, {"Location": "/loop"}, b"")]
    with pytest.raises(FetchError, match="too many redirects"):
        make_client(ft, max_redirects=3).get(site.url("/loop"))


def test_a_redirect_into_a_disallowed_path_is_blocked(site, ft):
    site.script["/go"] = [(302, {"Location": "/private/x"}, b"")]
    with pytest.raises(RobotsDisallowed):
        make_client(ft).get(site.url("/go"))
    assert site.count("/private/x") == 0


def test_redirects_can_be_turned_off(site, ft):
    site.script["/old"] = [(301, {"Location": "/new"}, b"")]
    assert make_client(ft, follow_redirects=False).get(site.url("/old")).status == 301


# ------------------------------------------------------------------ cache
def test_cache_serves_repeat_requests(site, ft, tmp_path):
    client = make_client(ft, cache_dir=str(tmp_path / "c"))
    first, second = client.get(site.url("/p")), client.get(site.url("/p"))
    assert not first.from_cache and second.from_cache and second.text == "page /p"
    assert site.count("/p") == 1


def test_cache_expires(site, ft, tmp_path):
    client = make_client(ft, cache_dir=str(tmp_path / "c"), cache_ttl=100)
    client.get(site.url("/p"))
    ft.now += 101
    assert not client.get(site.url("/p")).from_cache and site.count("/p") == 2


def test_errors_and_no_store_pages_are_not_cached(site, ft, tmp_path):
    site.script["/missing"] = [(404, {}, b"nope")]
    site.script["/secret"] = [(200, {"Cache-Control": "no-store"}, b"x")]
    client = make_client(ft, cache_dir=str(tmp_path / "c"))
    for path in ("/missing", "/secret"):
        client.get(site.url(path))
        client.get(site.url(path))
        assert site.count(path) == 2


# ---------------------------------------------------------------- proxies
def test_requests_go_through_an_http_proxy(site, ft):
    proxy = HttpProxy()
    try:
        resp = make_client(ft, proxies=[f"127.0.0.1:{proxy.port}"]).get(site.url("/p"))
    finally:
        proxy.close()
    assert resp.ok and resp.proxy == f"http://127.0.0.1:{proxy.port}" and proxy.handled >= 2   # robots + page


def test_requests_go_through_a_socks_proxy(site, ft):
    proxy = SocksProxy()
    try:
        resp = make_client(ft, proxies=[f"socks5h://127.0.0.1:{proxy.port}"]).get(site.url("/p"))
    finally:
        proxy.close()
    assert resp.ok and proxy.handled >= 2


def test_rotation_alternates_between_proxies(site, ft):
    one, two = HttpProxy(), HttpProxy()
    try:
        client = make_client(ft, proxies=[f"127.0.0.1:{one.port}", f"127.0.0.1:{two.port}"], respect_robots=False)
        used = [client.get(site.url(f"/{i}")).proxy for i in range(4)]
    finally:
        one.close()
        two.close()
    assert used[0] != used[1] and used[0] == used[2] and used[1] == used[3]


def test_a_dead_proxy_is_skipped_and_then_rested(site, ft, closed_port):
    good = HttpProxy()
    pool = ProxyPool([f"127.0.0.1:{closed_port}", f"127.0.0.1:{good.port}"], max_failures=1, clock=ft.clock)
    try:
        client = make_client(ft, proxies=pool)
        resp = client.get(site.url("/p"))
        assert resp.ok and resp.proxy == f"http://127.0.0.1:{good.port}"
        assert pool.healthy_count() == 1
    finally:
        good.close()


def test_all_proxies_dead_is_a_fetch_error(site, ft, closed_port):
    client = make_client(ft, proxies=[f"127.0.0.1:{closed_port}"], retries=1, respect_robots=False)
    with pytest.raises(FetchError):
        client.get(site.url("/p"))


def test_proxy_credentials_never_appear_in_results_or_errors(site, ft, closed_port):
    proxy = HttpProxy(credentials=("bob", "hunter2"))
    try:
        ok = make_client(ft, proxies=[f"http://bob:hunter2@127.0.0.1:{proxy.port}"]).get(site.url("/p"))
        assert ok.ok and "hunter2" not in ok.proxy
        with pytest.raises(FetchError) as err:
            make_client(ft, proxies=[f"http://bob:hunter2@127.0.0.1:{closed_port}"], retries=0, respect_robots=False).get(site.url("/p"))
        assert "hunter2" not in str(err.value)
    finally:
        proxy.close()


# ------------------------------------------------------------------ HTTPS
@pytest.fixture(scope="module")
def tls_site(tmp_path_factory):
    if shutil.which("openssl") is None:
        pytest.skip("openssl not installed")
    d = tmp_path_factory.mktemp("certs")
    cert, key = make_cert(d, "scrape-test")
    s = Site(cert, key)
    yield s, cert
    s.close()


@needs_openssl
def test_https_direct_and_through_a_connect_proxy(tls_site, ft):
    s, cert = tls_site
    direct = make_client(ft, cafile=cert).get(s.url("/secure", "https"))
    assert direct.ok and direct.text == "page /secure"
    proxy = HttpProxy()
    try:
        via = make_client(ft, cafile=cert, proxies=[f"127.0.0.1:{proxy.port}"]).get(s.url("/secure2", "https"))
    finally:
        proxy.close()
    assert via.ok and via.proxy


@needs_openssl
def test_https_with_an_untrusted_certificate_fails(tls_site, ft):
    s, _ = tls_site
    with pytest.raises(FetchError, match="certificate verification failed"):
        make_client(ft, retries=0, respect_robots=False).get(s.url("/secure", "https"))
