"""Proxy support: HTTP CONNECT, SOCKS4/4a and SOCKS5/5h, standard library only."""
from __future__ import annotations

import base64
import ipaddress
import socket
import struct
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import unquote, urlparse

SCHEMES = {"http": 8080, "socks5": 1080, "socks5h": 1080, "socks4": 1080, "socks4a": 1080}

SOCKS5_ERRORS = {
    1: "general SOCKS server failure",
    2: "connection not allowed by ruleset",
    3: "network unreachable",
    4: "host unreachable",
    5: "connection refused by the destination",
    6: "TTL expired",
    7: "command not supported",
    8: "address type not supported",
}


class ProxyError(Exception):
    """The proxy handshake failed or the proxy behaved unexpectedly."""


@dataclass
class ProxySpec:
    scheme: str
    host: str
    port: int
    username: Optional[str] = None
    password: Optional[str] = field(default=None, repr=False)

    @property
    def remote_dns(self) -> bool:
        """True when the proxy, not this machine, resolves destination hostnames."""
        return self.scheme in ("http", "socks5h", "socks4a")

    @property
    def key(self) -> tuple:
        return (self.scheme, self.host, self.port, self.username)

    @property
    def label(self) -> str:
        """Safe to print and log: never includes credentials."""
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{host}:{self.port}"

    def auth_header(self) -> Optional[str]:
        if self.username is None:
            return None
        token = base64.b64encode(f"{self.username}:{self.password or ''}".encode()).decode()
        return f"Basic {token}"


def parse_proxy(raw: str) -> ProxySpec:
    """Accept 'host:port' (treated as http), or scheme://[user:pass@]host[:port]."""
    raw = raw.strip()
    if not raw:
        raise ValueError("empty proxy")
    if "://" not in raw:
        raw = f"http://{raw}"
    parsed = urlparse(raw)
    scheme = parsed.scheme.lower()
    if scheme not in SCHEMES:
        raise ValueError(f"unsupported proxy scheme: {scheme} (use http, socks5, socks5h, socks4 or socks4a)")
    if not parsed.hostname:
        raise ValueError("could not find a host in the proxy address")
    try:
        port = parsed.port
    except ValueError:
        raise ValueError("invalid port in the proxy address") from None
    return ProxySpec(
        scheme, parsed.hostname, port or SCHEMES[scheme],
        unquote(parsed.username) if parsed.username else None,
        unquote(parsed.password) if parsed.password else None,
    )


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ProxyError("proxy closed the connection during the handshake")
        buf += chunk
    return buf


def _tunnel_http(sock: socket.socket, host: str, port: int, spec: ProxySpec) -> None:
    target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    lines = [f"CONNECT {target} HTTP/1.1", f"Host: {target}"]
    if spec.username is not None:
        lines.append(f"Proxy-Authorization: {spec.auth_header()}")
    sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            raise ProxyError("proxy closed the connection after CONNECT")
        data += chunk
        if len(data) > 65536:
            raise ProxyError("oversized response to CONNECT")
    status_line = data.split(b"\r\n", 1)[0].decode("latin-1")
    parts = status_line.split(" ", 2)
    if len(parts) < 2 or not parts[1].isdigit():
        raise ProxyError(f"not an HTTP proxy response: {status_line[:60]!r}")
    code = int(parts[1])
    if code == 407:
        raise ProxyError("proxy requires authentication (HTTP 407)")
    if code != 200:
        raise ProxyError(f"proxy refused CONNECT: {status_line[:80]}")


def _tunnel_socks5(sock: socket.socket, host: str, port: int, spec: ProxySpec) -> None:
    methods = b"\x00\x02" if spec.username is not None else b"\x00"
    sock.sendall(b"\x05" + bytes([len(methods)]) + methods)
    version, method = _recv_exact(sock, 2)
    if version != 5:
        raise ProxyError("not a SOCKS5 proxy (bad version in reply)")
    if method == 0xFF:
        raise ProxyError("SOCKS5 proxy accepts none of the offered authentication methods")
    if method == 0x02:
        user, pw = spec.username.encode(), (spec.password or "").encode()
        if len(user) > 255 or len(pw) > 255:
            raise ProxyError("credentials too long for SOCKS5")
        sock.sendall(b"\x01" + bytes([len(user)]) + user + bytes([len(pw)]) + pw)
        if _recv_exact(sock, 2)[1] != 0:
            raise ProxyError("SOCKS5 authentication failed (check the username and password)")
    elif method != 0:
        raise ProxyError(f"unsupported SOCKS5 authentication method {method}")

    request = b"\x05\x01\x00"
    try:
        ip = ipaddress.ip_address(host)
        request += (b"\x01" if ip.version == 4 else b"\x04") + ip.packed
    except ValueError:
        if spec.remote_dns:
            name = host.encode("idna")
            if len(name) > 255:
                raise ProxyError("hostname too long for SOCKS5") from None
            request += b"\x03" + bytes([len(name)]) + name
        else:
            try:  # IPv4 first: the widest compatibility with SOCKS servers
                infos = sorted(socket.getaddrinfo(host, port, type=socket.SOCK_STREAM),
                               key=lambda i: i[0] != socket.AF_INET)
                family, _, _, _, addr = infos[0]
            except socket.gaierror as exc:
                raise ProxyError(f"could not resolve {host} locally: {exc.strerror or exc}") from None
            request += (b"\x01" if family == socket.AF_INET else b"\x04") + socket.inet_pton(family, addr[0])
    sock.sendall(request + struct.pack("!H", port))

    _, reply, _, atyp = _recv_exact(sock, 4)
    if reply != 0:
        raise ProxyError(f"SOCKS5 connect failed: {SOCKS5_ERRORS.get(reply, f'code {reply}')}")
    if atyp == 1:
        _recv_exact(sock, 4 + 2)
    elif atyp == 4:
        _recv_exact(sock, 16 + 2)
    elif atyp == 3:
        _recv_exact(sock, _recv_exact(sock, 1)[0] + 2)
    else:
        raise ProxyError("SOCKS5 reply has an unknown address type")


def _tunnel_socks4(sock: socket.socket, host: str, port: int, spec: ProxySpec) -> None:
    userid = (spec.username or "").encode() + b"\x00"
    tail = b""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if spec.remote_dns:  # SOCKS4a: invalid IP 0.0.0.1 followed by the hostname
            packed, tail = b"\x00\x00\x00\x01", host.encode("idna") + b"\x00"
        else:
            try:
                packed = socket.inet_aton(socket.gethostbyname(host))
            except socket.gaierror as exc:
                raise ProxyError(f"could not resolve {host} locally: {exc.strerror or exc}") from None
    else:
        if ip.version != 4:
            raise ProxyError("SOCKS4 cannot carry IPv6 addresses")
        packed = ip.packed
    sock.sendall(b"\x04\x01" + struct.pack("!H", port) + packed + userid + tail)
    reply = _recv_exact(sock, 8)
    if reply[0] != 0:
        raise ProxyError("not a SOCKS4 proxy (bad reply)")
    if reply[1] != 0x5A:
        raise ProxyError(f"SOCKS4 request rejected (code {reply[1]:#04x})")


def open_tunnel(spec: ProxySpec, host: str, port: int, timeout: float = 15.0) -> socket.socket:
    """Return a socket connected to host:port through the proxy (a raw TCP tunnel)."""
    sock = socket.create_connection((spec.host, spec.port), timeout=timeout)
    try:
        sock.settimeout(timeout)
        if spec.scheme == "http":
            _tunnel_http(sock, host, port, spec)
        elif spec.scheme.startswith("socks5"):
            _tunnel_socks5(sock, host, port, spec)
        else:
            _tunnel_socks4(sock, host, port, spec)
    except BaseException:
        sock.close()
        raise
    return sock
