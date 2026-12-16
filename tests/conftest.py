import socket

import pytest

from .servers import Site


class FakeTime:
    """Deterministic clock: sleeping advances time instantly and is recorded."""

    def __init__(self):
        self.now = 1000.0
        self.sleeps = []

    def clock(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(round(seconds, 3))
        self.now += seconds

    def wall(self):
        return 1_700_000_000 + self.now


@pytest.fixture
def ft():
    return FakeTime()


@pytest.fixture
def site():
    s = Site()
    yield s
    s.close()


@pytest.fixture
def closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port
