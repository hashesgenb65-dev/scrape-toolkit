import pytest

from scrapetool.pool import NoHealthyProxy, ProxyPool
from scrapetool.proxy import parse_proxy
from scrapetool.transport import TransportError, request_once

from .servers import HttpProxy, Site, SocksProxy


# ------------------------------------------------------------- parse_proxy
@pytest.mark.parametrize("raw,scheme,host,port", [
    ("127.0.0.1:3128", "http", "127.0.0.1", 3128),
    ("http://proxy.test", "http", "proxy.test", 8080),
    ("socks5://proxy.test", "socks5", "proxy.test", 1080),
    ("socks5h://proxy.test:9050", "socks5h", "proxy.test", 9050),
    ("SOCKS4A://10.0.0.1:1081", "socks4a", "10.0.0.1", 1081),
])
def test_parse_proxy(raw, scheme, host, port):
    spec = parse_proxy(raw)
    assert (spec.scheme, spec.host, spec.port) == (scheme, host, port)


def test_credentials_are_decoded_and_never_in_label_or_repr():
    spec = parse_proxy("socks5h://bob:p%40ss@proxy.test:9050")
    assert (spec.username, spec.password) == ("bob", "p@ss")
    assert "bob" not in spec.label and "p@ss" not in spec.label and "p@ss" not in repr(spec)


@pytest.mark.parametrize("bad", ["", "  ", "ftp://h:1", "socks6://h", "http://:80", "http://h:99999"])
def test_bad_proxies_are_rejected(bad):
    with pytest.raises(ValueError):
        parse_proxy(bad)


# --------------------------------------------------------------- pool logic
def make_pool(ft, proxies=("http://a:1", "http://b:1", "http://c:1"), **kw):
    kw.setdefault("cooldown", 60.0)
    kw.setdefault("max_failures", 2)
    return ProxyPool(proxies, clock=ft.clock, **kw)


def labels(pool, n):
    return [pool.next().host for _ in range(n)]


def test_round_robin_cycles(ft):
    assert labels(make_pool(ft), 6) == ["a", "b", "c", "a", "b", "c"]


def test_empty_pool_is_rejected():
    with pytest.raises(ValueError):
        ProxyPool([])


def test_bad_strategy_is_rejected():
    with pytest.raises(ValueError):
        ProxyPool(["a:1"], strategy="best")


def test_a_failing_proxy_rests_then_returns(ft):
    pool = make_pool(ft)
    a = pool.next()
    pool.report_failure(a)
    assert pool.healthy_count() == 3          # one failure is tolerated
    pool.report_failure(a)
    assert pool.healthy_count() == 2
    assert "a" not in labels(pool, 4)
    ft.now += 61
    assert pool.healthy_count() == 3


def test_rest_time_doubles_on_repeated_trips_and_success_resets(ft):
    pool = make_pool(ft, proxies=["http://a:1"], cooldown=10, max_failures=1)
    a = pool.next()
    pool.report_failure(a)
    assert pool.stats()[0]["resting_for"] == 10.0
    ft.now += 11
    pool.report_failure(a)
    assert pool.stats()[0]["resting_for"] == 20.0
    ft.now += 21
    pool.report_success(a)
    pool.report_failure(a)
    assert pool.stats()[0]["resting_for"] == 10.0


def test_rest_time_is_capped(ft):
    pool = make_pool(ft, proxies=["http://a:1"], cooldown=100, max_failures=1, max_cooldown=150)
    a = pool.next()
    for _ in range(4):
        pool.report_failure(a)
        ft.now += 1000
    pool.report_failure(a)
    assert pool.stats()[0]["resting_for"] == 150.0


def test_all_resting_raises(ft):
    pool = make_pool(ft, proxies=["http://a:1"], max_failures=1)
    pool.report_failure(pool.next())
    with pytest.raises(NoHealthyProxy):
        pool.next()


def test_random_strategy_only_returns_healthy_proxies(ft):
    pool = make_pool(ft, strategy="random", max_failures=1)
    for _ in range(2):
        pool.report_failure(pool.next())
    assert pool.healthy_count() == 1
    survivors = {pool.next().host for _ in range(20)}
    assert len(survivors) == 1


def test_stats_and_unknown_proxy_reports_are_safe(ft):
    pool = make_pool(ft)
    pool.report_success(pool.next())
    pool.report_failure(parse_proxy("http://unknown:9"))
    stats = pool.stats()
    assert stats[0]["successes"] == 1 and all(s["healthy"] for s in stats)


def test_from_file_skips_comments_and_blanks(tmp_path, ft):
    path = tmp_path / "p.txt"
    path.write_text("# my proxies\nhttp://a:1\n\nsocks5h://b:2  # fast\n")
    pool = ProxyPool.from_file(str(path), clock=ft.clock)
    assert len(pool) == 2


# --------------------------------------------------- real tunnels (local)
@pytest.fixture
def http_proxy():
    p = HttpProxy()
    yield p
    p.close()


@pytest.fixture
def socks_proxy():
    p = SocksProxy()
    yield p
    p.close()


def test_request_through_an_http_proxy(site, http_proxy):
    raw = request_once(site.url("/hello"), parse_proxy(f"127.0.0.1:{http_proxy.port}"), timeout=3)
    assert raw.status == 200 and raw.body == b"page /hello"
    assert http_proxy.handled == 1
    assert site.headers_of("/hello")[0]["host"] == f"127.0.0.1:{site.port}"


@pytest.mark.parametrize("scheme", ["socks5", "socks5h", "socks4", "socks4a"])
def test_request_through_socks_proxies(site, socks_proxy, scheme):
    raw = request_once(site.url("/hello"), parse_proxy(f"{scheme}://127.0.0.1:{socks_proxy.port}"), timeout=3)
    assert raw.status == 200 and socks_proxy.handled == 1


def test_proxy_authentication():
    site = Site()
    proxy = HttpProxy(credentials=("bob", "s3cret"))
    socks = SocksProxy(credentials=("bob", "s3cret"))
    try:
        good = request_once(site.url("/"), parse_proxy(f"http://bob:s3cret@127.0.0.1:{proxy.port}"), timeout=3)
        assert good.status == 200
        # plain HTTP is forwarded, so a refusal arrives as a 407 response
        bad = request_once(site.url("/"), parse_proxy(f"http://bob:bad@127.0.0.1:{proxy.port}"), timeout=3)
        assert bad.status == 407
        assert request_once(site.url("/"), parse_proxy(f"socks5://bob:s3cret@127.0.0.1:{socks.port}"), timeout=3).status == 200
        with pytest.raises(TransportError, match="authentication failed"):
            request_once(site.url("/"), parse_proxy(f"socks5://bob:bad@127.0.0.1:{socks.port}"), timeout=3)
    finally:
        site.close()
        proxy.close()
        socks.close()


def test_dead_proxy_raises_a_transport_error(site, closed_port):
    with pytest.raises(TransportError, match="refused"):
        request_once(site.url("/"), parse_proxy(f"127.0.0.1:{closed_port}"), timeout=2)


def test_pool_check_reports_working_and_dead_proxies(site, http_proxy, closed_port):
    pool = ProxyPool([f"http://127.0.0.1:{http_proxy.port}", f"http://127.0.0.1:{closed_port}"], max_failures=1)
    results = pool.check(site.url("/"), timeout=2, workers=2)
    by_proxy = {r.proxy: r for r in results}
    good, dead = by_proxy[f"http://127.0.0.1:{http_proxy.port}"], by_proxy[f"http://127.0.0.1:{closed_port}"]
    assert good.ok and good.status == 200 and good.elapsed_ms is not None
    assert not dead.ok and "refused" in dead.error
    assert pool.healthy_count() == 1
