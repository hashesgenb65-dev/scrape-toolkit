"""Local servers used by the tests, so the suite runs offline: a configurable site,
HTTP and SOCKS proxies, and an optional TLS site."""
import base64
import gzip
import json
import select
import socket
import socketserver
import ssl
import struct
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PROXY_SOURCE = "127.0.0.2"


def _alias_works() -> bool:
    s = socket.socket()
    try:
        s.bind((PROXY_SOURCE, 0))
        return True
    except OSError:
        return False
    finally:
        s.close()


USE_ALIAS = _alias_works()


# --------------------------------------------------------------------- site
class _SiteHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, status, body, headers=None):
        self.send_response(status)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        site = self.server.site
        path = self.path.split("?")[0]
        with site.lock:
            site.requests.append((self.path, {k.lower(): v for k, v in self.headers.items()}))
        if path == "/robots.txt":
            return self._send(site.robots_status, site.robots.encode(), {"Content-Type": "text/plain"})
        steps = site.script.get(path)
        if steps:
            with site.lock:
                status, headers, body = steps.pop(0) if len(steps) > 1 else steps[0]
            return self._send(status, body, headers)
        if path in site.gzip_paths and "gzip" in self.headers.get("Accept-Encoding", ""):
            return self._send(200, gzip.compress(b"compressed page"), {"Content-Encoding": "gzip"})
        if path == "/big":
            return self._send(200, b"x" * 2000)
        self._send(200, f"page {path}".encode(), {"Content-Type": "text/html; charset=utf-8"})


class Site:
    """script: path -> list of (status, headers, body); steps are used in order and the
    last one repeats. requests: every request received, as (path, headers)."""

    def __init__(self, certfile=None, keyfile=None):
        self.robots = "User-agent: *\nDisallow: /private/\n"
        self.robots_status = 200
        self.script = {}
        self.gzip_paths = set()
        self.requests = []
        self.lock = threading.Lock()
        self._srv = ThreadingHTTPServer(("127.0.0.1", 0), _SiteHandler)
        self._srv.daemon_threads = True
        self._srv.site = self
        if certfile:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile, keyfile)
            self._srv.socket = ctx.wrap_socket(self._srv.socket, server_side=True)
        self.port = self._srv.server_address[1]
        threading.Thread(target=self._srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

    def url(self, path="/", scheme="http", host="127.0.0.1"):
        return f"{scheme}://{host}:{self.port}{path}"

    def count(self, path):
        with self.lock:
            return sum(1 for p, _ in self.requests if p.split("?")[0] == path)

    def headers_of(self, path):
        with self.lock:
            return [h for p, h in self.requests if p.split("?")[0] == path]

    def close(self):
        self._srv.shutdown()
        self._srv.server_close()


def make_cert(directory, name):
    cert, key = directory / f"{name}.pem", directory / f"{name}.key"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
         "-keyout", str(key), "-out", str(cert), "-days", "2", "-subj", f"/CN={name}",
         "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost"],
        check=True, capture_output=True)
    return str(cert), str(key)


# ----------------------------------------------------------------- plumbing
class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def _serve(handler):
    class H(socketserver.BaseRequestHandler):
        def handle(self):
            try:
                handler(self.request)
            except (OSError, ValueError):
                pass
            finally:
                self.request.close()

    srv = _Server(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    return srv


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("closed")
        buf += chunk
    return buf


def _read_head(sock):
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            raise OSError("closed")
        data += chunk
    head, rest = data.split(b"\r\n\r\n", 1)
    return head.decode("latin-1"), rest


def _upstream(host, port):
    kwargs = {"source_address": (PROXY_SOURCE, 0)} if USE_ALIAS else {}
    return socket.create_connection((host, port), timeout=5, **kwargs)


def _pipe(a, b):
    try:
        while True:
            ready, _, _ = select.select([a, b], [], [], 5)
            if not ready:
                return
            for s in ready:
                data = s.recv(65536)
                if not data:
                    return
                (b if s is a else a).sendall(data)
    except OSError:
        return


class _Base:
    def __init__(self, handler):
        self._srv = _serve(handler)
        self.port = self._srv.server_address[1]

    def close(self):
        self._srv.shutdown()
        self._srv.server_close()


class HttpProxy(_Base):
    """Forwards plain HTTP and tunnels CONNECT. Counts what it handled."""

    def __init__(self, credentials=None):
        self.credentials = credentials
        self.handled = 0
        super().__init__(self._handle)

    def _authorised(self, headers):
        if not self.credentials:
            return True
        token = base64.b64encode(f"{self.credentials[0]}:{self.credentials[1]}".encode()).decode()
        return headers.get("proxy-authorization") == f"Basic {token}"

    def _handle(self, client):
        head, _ = _read_head(client)
        lines = head.split("\r\n")
        method, target, _ = lines[0].split(" ", 2)
        headers = {k.strip().lower(): v.strip() for k, v in (line.split(":", 1) for line in lines[1:] if ":" in line)}
        if not self._authorised(headers):
            client.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
            return
        self.handled += 1
        if method == "CONNECT":
            host, port = target.rsplit(":", 1)
            with _upstream(host, int(port)) as up:
                client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                _pipe(client, up)
            return
        netloc, _, path = target.split("://", 1)[1].partition("/")
        host, _, port = netloc.partition(":")
        out = [f"GET /{path} HTTP/1.1"] + [f"{k}: {v}" for k, v in headers.items() if not k.startswith("proxy-")]
        with _upstream(host, int(port or 80)) as up:
            up.sendall(("\r\n".join(out) + "\r\n\r\n").encode("latin-1"))
            while True:
                data = up.recv(65536)
                if not data:
                    break
                client.sendall(data)


class SocksProxy(_Base):
    """SOCKS5 (with optional user/pass) and SOCKS4/4a."""

    def __init__(self, credentials=None):
        self.credentials = credentials
        self.handled = 0
        super().__init__(self._handle)

    def _handle(self, client):
        version = _recv_exact(client, 1)[0]
        if version == 5:
            self._socks5(client)
        elif version == 4:
            self._socks4(client)

    def _socks5(self, client):
        methods = _recv_exact(client, _recv_exact(client, 1)[0])
        want = 2 if self.credentials else 0
        if want not in methods:
            client.sendall(b"\x05\xff")
            return
        client.sendall(bytes([5, want]))
        if want == 2:
            _recv_exact(client, 1)
            user = _recv_exact(client, _recv_exact(client, 1)[0]).decode()
            pw = _recv_exact(client, _recv_exact(client, 1)[0]).decode()
            if (user, pw) != self.credentials:
                client.sendall(b"\x01\x01")
                return
            client.sendall(b"\x01\x00")
        _, _, _, atyp = _recv_exact(client, 4)
        if atyp == 1:
            host = socket.inet_ntoa(_recv_exact(client, 4))
        elif atyp == 3:
            host = _recv_exact(client, _recv_exact(client, 1)[0]).decode()
        else:
            client.sendall(b"\x05\x08\x00\x01" + b"\x00" * 6)
            return
        port = struct.unpack("!H", _recv_exact(client, 2))[0]
        try:
            up = _upstream(host, port)
        except OSError:
            client.sendall(b"\x05\x05\x00\x01" + b"\x00" * 6)
            return
        self.handled += 1
        with up:
            client.sendall(b"\x05\x00\x00\x01" + b"\x00" * 6)
            _pipe(client, up)

    def _socks4(self, client):
        _, port, ip = struct.unpack("!BH4s", _recv_exact(client, 7))
        while _recv_exact(client, 1) != b"\x00":
            pass
        if ip[:3] == b"\x00\x00\x00" and ip[3] != 0:
            name = b""
            while (c := _recv_exact(client, 1)) != b"\x00":
                name += c
            host = name.decode()
        else:
            host = socket.inet_ntoa(ip)
        try:
            up = _upstream(host, port)
        except OSError:
            client.sendall(b"\x00\x5b" + b"\x00" * 6)
            return
        self.handled += 1
        with up:
            client.sendall(b"\x00\x5a" + b"\x00" * 6)
            _pipe(client, up)
