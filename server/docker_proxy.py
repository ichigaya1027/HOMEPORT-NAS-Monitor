#!/usr/bin/env python3
"""
HOMEPORT Docker read-only proxy
================================
The monitor runs as an unprivileged account and deliberately does not join the
`docker` group (which is effectively root-equivalent). This tiny localhost-only
proxy is the only component that reads /var/run/docker.sock, and it exposes only:

    GET /containers/json?all=1   -> minimal container list
    GET /health

No start/stop/exec/logs or arbitrary Docker API paths are forwarded.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

VERSION = "1.2.14"
DOCKER_SOCKET = "/var/run/docker.sock"
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_CLIENTS = 16


def normalize_host_header(value: str) -> str:
    """Return the hostname part of a Host header (ports and brackets removed)."""
    text = str(value or "").strip().lower()
    if not text:
        return ""
    if text.startswith("["):
        end = text.find("]")
        if end <= 1:
            return ""
        host = text[1:end]
        rest = text[end + 1:]
        if rest and not (rest.startswith(":") and rest[1:].isdigit()):
            return ""
        return host
    if text.count(":") == 1:
        host, port = text.rsplit(":", 1)
        if port.isdigit():
            return host
    return text


def host_header_allowed(value: str) -> bool:
    host = normalize_host_header(value)
    if not host:
        return False
    if os.environ.get("NAS_MONITOR_DOCKER_ALLOW_REMOTE") == "1":
        return True
    return host in {"127.0.0.1", "localhost", "::1"}


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: float = 5.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self.socket_path = socket_path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.socket_path)


class ProxyHandler(BaseHTTPRequestHandler):
    server_version = "HOMEPORT-DockerProxy/" + VERSION
    protocol_version = "HTTP/1.1"
    # Bound how long an incomplete request can occupy a handler thread.
    timeout = 10

    def log_message(self, fmt: str, *args) -> None:
        print("%s - %s" % (self.address_string(), fmt % args), flush=True)

    def _json(self, status: int, payload) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        # The proxy is localhost-only and has no need for keep-alive. Closing
        # also prevents an idle client from pinning a handler thread forever.
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self) -> None:
        if not host_header_allowed(self.headers.get("Host", "")):
            self._json(403, {"error": "Host header not allowed"})
            return
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            self._json(200, {"status": "ok", "version": VERSION})
            return
        if parsed.path != "/containers/json":
            self._json(404, {"error": "only GET /containers/json?all=1 is allowed"})
            return
        query = parse_qs(parsed.query)
        if query.get("all", ["1"])[0] not in ("1", "true"):
            self._json(400, {"error": "all=1 is required"})
            return
        connection = None
        try:
            connection = UnixHTTPConnection(DOCKER_SOCKET, timeout=5)
            connection.request("GET", "/containers/json?all=1")
            response = connection.getresponse()
            raw = response.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                self._json(502, {"error": "docker API response exceeds " + str(MAX_RESPONSE_BYTES) + " bytes"})
                return
            if response.status != 200:
                self._json(502, {"error": "docker API returned HTTP " + str(response.status)})
                return
            try:
                data = json.loads(raw)
            except ValueError:
                self._json(502, {"error": "docker API returned invalid JSON"})
                return
        except http.client.HTTPException as exc:
            self._json(502, {"error": "docker API response error: " + str(exc)})
            return
        except OSError as exc:
            self._json(503, {"error": "docker socket unavailable: " + str(exc)})
            return
        finally:
            if connection is not None:
                try:
                    connection.close()
                except OSError:
                    pass

        minimal = []
        if isinstance(data, list):
            for item in data:
                if not isinstance(item, dict):
                    continue
                names = item.get("Names")
                if not isinstance(names, list):
                    names = []
                names = [name for name in names if isinstance(name, str)]
                minimal.append({
                    "Names": names,
                    "State": item.get("State") if isinstance(item.get("State"), str) else None,
                    "Status": item.get("Status") if isinstance(item.get("Status"), str) else None,
                    "Image": item.get("Image") if isinstance(item.get("Image"), str) else None,
                })
        self._json(200, minimal)

    def do_HEAD(self) -> None:
        self.do_GET()


class LimitedThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, handler, max_clients: int = MAX_CLIENTS) -> None:
        self._client_slots = threading.BoundedSemaphore(max(1, int(max_clients)))
        super().__init__(address, handler)

    def process_request(self, request, client_address) -> None:
        if not self._client_slots.acquire(blocking=False):
            try:
                request.settimeout(2.0)
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Length: 0\r\nConnection: close\r\n\r\n"
                )
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._client_slots.release()
            raise

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._client_slots.release()


def main() -> None:
    parser = argparse.ArgumentParser(description="HOMEPORT read-only Docker proxy")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=2377)
    parser.add_argument("--max-clients", type=int, default=MAX_CLIENTS)
    args = parser.parse_args()
    loopback = args.host in ("localhost", "::1") or args.host.startswith("127.")
    if not loopback and os.environ.get("NAS_MONITOR_DOCKER_ALLOW_REMOTE") != "1":
        parser.error(
            "refusing to listen on non-loopback host %r; "
            "set NAS_MONITOR_DOCKER_ALLOW_REMOTE=1 only if you really need remote access" % args.host
        )
    server = LimitedThreadingHTTPServer((args.host, args.port), ProxyHandler, args.max_clients)
    server.daemon_threads = True
    print("HOMEPORT Docker proxy %s on %s:%d" % (VERSION, args.host, args.port), flush=True)
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
