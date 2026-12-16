"""A local echo server that shows what your HTTP client looks like to a website."""
from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional

from .defense import Shield


class _Handler(BaseHTTPRequestHandler):
    server_version = "scrapetool-inspect"

    def log_message(self, *args):
        pass

    def do_GET(self):
        headers = list(self.headers.items())          # in the order they were sent
        verdict = self.server.shield.evaluate(self.client_address[0], "GET", self.path.split("?")[0], dict(headers))
        body = json.dumps({
            "client_ip": self.client_address[0],
            "method": "GET",
            "path": self.path,
            "headers": [[k, v] for k, v in headers],
            "bot_score": verdict.score,
            "action": verdict.action,
            "reasons": verdict.reasons,
        }, indent=2).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def make_server(host: str = "127.0.0.1", port: int = 8080, shield: Optional[Shield] = None) -> ThreadingHTTPServer:
    """Rate limiting is off by default here, so the score reflects the headers only."""
    server = ThreadingHTTPServer((host, port), _Handler)
    server.daemon_threads = True
    server.shield = shield or Shield(rate_limit=10 ** 9)
    return server
