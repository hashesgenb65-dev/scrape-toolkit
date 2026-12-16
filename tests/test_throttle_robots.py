import threading

import pytest

from scrapetool.robots import RobotsCache, agent_token
from scrapetool.throttle import Throttle


# ---------------------------------------------------------------- throttle
def make_throttle(ft, **kw):
    return Throttle(kw.pop("delay", 1.0), kw.pop("jitter", 0.0), ft.clock, ft.sleep, kw.pop("rng", lambda: 0.0))


def test_first_request_to_a_host_is_not_delayed(ft):
    assert make_throttle(ft).wait("a.test") == 0
    assert ft.sleeps == []


def test_second_request_waits_for_the_delay(ft):
    t = make_throttle(ft)
    t.wait("a.test")
    assert t.wait("a.test") == 1.0
    assert ft.sleeps == [1.0]


def test_no_wait_once_enough_time_has_passed(ft):
    t = make_throttle(ft)
    t.wait("a.test")
    ft.now += 5
    assert t.wait("a.test") == 0


def test_hosts_are_independent(ft):
    t = make_throttle(ft)
    t.wait("a.test")
    assert t.wait("b.test") == 0


def test_min_delay_from_robots_wins_when_longer(ft):
    t = make_throttle(ft)
    t.wait("a.test", min_delay=5)
    assert t.wait("a.test", min_delay=5) == 5.0


def test_jitter_adds_up_to_a_fraction_of_the_delay(ft):
    t = make_throttle(ft, jitter=0.5, rng=lambda: 1.0)
    t.wait("a.test")
    assert t.wait("a.test") == 1.5


def test_concurrent_callers_get_separate_slots():
    waits, lock = [], threading.Lock()
    t = Throttle(1.0, 0.0, clock=lambda: 50.0, sleep=lambda s: None, rng=lambda: 0.0)

    def go():
        w = t.wait("a.test")
        with lock:
            waits.append(w)

    threads = [threading.Thread(target=go) for _ in range(5)]
    [th.start() for th in threads]
    [th.join() for th in threads]
    assert sorted(waits) == [0.0, 1.0, 2.0, 3.0, 4.0]


# ------------------------------------------------------------------ robots
UA = "scrape-toolkit/1.0 (+https://example.test)"


def cache(ft, status=200, text="", error=None, **kw):
    calls = []

    def fetch(url):
        calls.append(url)
        if error:
            raise error
        return status, text

    return RobotsCache(fetch, clock=ft.clock, **kw), calls


def test_agent_token():
    assert agent_token(UA) == "scrape-toolkit"
    assert agent_token("Bot/2.0") == "Bot"
    assert agent_token("") == "*"


def test_rules_are_applied_and_reason_is_given(ft):
    c, _ = cache(ft, text="User-agent: *\nDisallow: /private/\n")
    assert c.check("http://a.test/ok", UA).allowed
    blocked = c.check("http://a.test/private/x", UA)
    assert not blocked.allowed and "disallowed by robots.txt" in blocked.reason


def test_specific_user_agent_group_beats_wildcard(ft):
    text = "User-agent: *\nDisallow: /\n\nUser-agent: scrape-toolkit\nAllow: /\n"
    c, _ = cache(ft, text=text)
    assert c.check("http://a.test/page", UA).allowed


def test_crawl_delay_is_reported(ft):
    c, _ = cache(ft, text="User-agent: *\nCrawl-delay: 7\n")
    assert c.check("http://a.test/", UA).crawl_delay == 7.0


@pytest.mark.parametrize("status", [404, 403, 410])
def test_4xx_means_no_rules(ft, status):
    c, _ = cache(ft, status=status)
    result = c.check("http://a.test/anything", UA)
    assert result.allowed and "no robots.txt" in result.reason


@pytest.mark.parametrize("status", [500, 503, 429])
def test_server_errors_mean_do_not_crawl(ft, status):
    c, _ = cache(ft, status=status)
    result = c.check("http://a.test/", UA)
    assert not result.allowed and "unavailable" in result.reason


def test_network_failure_means_do_not_crawl_unless_configured(ft):
    c, _ = cache(ft, error=OSError("boom"))
    result = c.check("http://a.test/", UA)
    assert not result.allowed and "could not be fetched" in result.reason
    c2, _ = cache(ft, error=OSError("boom"), on_error="allow")
    assert c2.check("http://a.test/", UA).allowed


def test_result_is_cached_per_origin_until_the_ttl_expires(ft):
    c, calls = cache(ft, text="User-agent: *\nDisallow:\n", ttl=100)
    c.check("http://a.test/1", UA)
    c.check("http://a.test/2", UA)
    assert calls == ["http://a.test/robots.txt"]
    c.check("http://b.test/1", UA)
    assert len(calls) == 2
    ft.now += 101
    c.check("http://a.test/3", UA)
    assert len(calls) == 3
