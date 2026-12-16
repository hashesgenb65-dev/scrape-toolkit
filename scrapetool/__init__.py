"""scrape-toolkit: a polite scraping client, a proxy pool, and anti-bot defence helpers.

Standard library only (Python 3.10+).
"""
__version__ = "1.0.0"

from .client import FetchError, PoliteClient, Response, RobotsDisallowed  # noqa: E402
from .defense import Shield, Verdict  # noqa: E402
from .pool import NoHealthyProxy, ProxyPool  # noqa: E402
from .proxy import ProxySpec, parse_proxy  # noqa: E402

__all__ = [
    "FetchError", "PoliteClient", "Response", "RobotsDisallowed", "Shield", "Verdict",
    "NoHealthyProxy", "ProxyPool", "ProxySpec", "parse_proxy", "__version__",
]
