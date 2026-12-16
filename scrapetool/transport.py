"""One HTTP GET, directly or through a proxy. No retries, no politeness: see client.py."""
from __future__ import annotations

import http.client
import socket
import ssl
import time
import zlib
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlparse

from .proxy import ProxyError, ProxySpec, open_tunnel

DEFAULT_MAX_BYTES = 5_000_000


class TransportError(Exception):
    """The request could not be completed (connection, TLS, timeout, proxy or protocol problem)."""


@dataclass
class RawResponse:
    url: str
    status: int
    headers: dict = field(default_factory=dict)   # lower-cased names
    body: bytes = b""
    elapsed: float = 0.0                           # seconds


def _gunzip(data: bytes, limit: int) -> bytes:
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        out = d.decompress(data, limit + 1)
    except zlib.error as exc:
        raise TransportError(f"bad gzip body: {exc}") from None
    if len(out) > limit or d.unconsumed_tail:
        raise TransportError("response too large")
    return out


def _ssl_text(exc: ssl.SSLError) -> str:
    if "timed out" in str(exc):
        return "TLS handshake timed out"
    return f"TLS error: {exc.reason or exc}"


def request_once(url: str, proxy: Optional[ProxySpec] = None, headers: Optional[dict] = None,
                 timeout: float = 15.0, ctx: Optional[ssl.SSLContext] = None,
                 max_bytes: int = DEFAULT_MAX_BYTES) -> RawResponse:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise TransportError(f"invalid URL: {url}")
    https = parsed.scheme == "https"
    host = parsed.hostname
    try:
        port = parsed.port or (443 if https else 80)
    except ValueError:
        raise TransportError("invalid port in URL") from None
    path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
    host_header = (f"[{host}]" if ":" in host else host) + (f":{parsed.port}" if parsed.port else "")

    sent = {"Host": host_header, "Connection": "close", "Accept-Encoding": "gzip"}
    for name, value in (headers or {}).items():
        for existing in [k for k in sent if k.lower() == name.lower()]:
            del sent[existing]
        sent[name] = value

    start = time.perf_counter()
    sock = conn = None
    try:
        target = path
        if proxy is None:
            sock = socket.create_connection((host, port), timeout=timeout)
        elif proxy.scheme == "http" and not https:
            # Plain HTTP through an HTTP proxy is forwarded, not tunnelled.
            sock = socket.create_connection((proxy.host, proxy.port), timeout=timeout)
            target = parsed._replace(fragment="").geturl()
            if proxy.username is not None:
                sent["Proxy-Authorization"] = proxy.auth_header()
        else:
            sock = open_tunnel(proxy, host, port, timeout)
        sock.settimeout(timeout)
        if https:
            sock = (ctx or ssl.create_default_context()).wrap_socket(sock, server_hostname=host)

        conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.sock = sock
        conn.request("GET", target, headers=sent)
        resp = conn.getresponse()
        body = resp.read(max_bytes + 1)
        if len(body) > max_bytes:
            raise TransportError("response too large")
        resp_headers = {}
        for name, value in resp.getheaders():
            name = name.lower()
            resp_headers[name] = f"{resp_headers[name]}, {value}" if name in resp_headers else value
        if resp_headers.get("content-encoding", "").lower() == "gzip":
            body = _gunzip(body, max_bytes)
            resp_headers.pop("content-encoding")
        return RawResponse(url, resp.status, resp_headers, body, time.perf_counter() - start)
    except TransportError:
        raise
    except ProxyError as exc:
        raise TransportError(str(exc)) from None
    except ssl.SSLCertVerificationError as exc:
        raise TransportError(f"certificate verification failed: {exc.verify_message}") from None
    except ssl.SSLError as exc:
        raise TransportError(_ssl_text(exc)) from None
    except (socket.timeout, TimeoutError):
        raise TransportError("timed out") from None
    except ConnectionRefusedError:
        raise TransportError("connection refused") from None
    except (http.client.HTTPException, OSError) as exc:
        raise TransportError(str(exc) or exc.__class__.__name__) from None
    finally:
        if conn is not None:
            conn.close()
        elif sock is not None:
            sock.close()
