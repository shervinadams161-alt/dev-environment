"""Prometheus scrape endpoint on a dedicated port.

Kept off the main API port on purpose: the API is authenticated and mutates state, while
``/metrics`` must be scrapeable by a monitoring system that holds no SELF credentials.  Binding is
configurable; the default is ``0.0.0.0:9464`` so the platform preview and an in-cluster scraper can
both reach it, and it exposes only metrics that were already derivable from the state database and
the audit log — no command output, no environment, no token.

If you need it host-only, set ``SELF_METRICS_BIND=127.0.0.1``.
"""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from ..core.logging import get_logger
from .metrics import CONTENT_TYPE, CollectorSet, Registry

log = get_logger("monitoring.server")


def make_handler(registry: Registry, collectors: CollectorSet, *, health_snapshot: Any = None):
    """Build a handler class bound to one registry.

    ``health_snapshot`` is an optional zero-argument callable returning a ``HealthReport``; when
    provided, ``/healthz`` is served here too so a probe does not need API credentials.
    """

    class Handler(BaseHTTPRequestHandler):
        server_version = "SELF-metrics/1"
        sys_version = ""

        def log_message(self, fmt: str, *args: Any) -> None:  # noqa: D401 - silence access log
            log.debug(
                "metrics access",
                extra={"event": "metrics.access", "path": self.path, "msg": fmt % args},
            )

        def _send(self, status: int, body: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802 - http.server API
            path = self.path.split("?", 1)[0]
            if path in ("/metrics", "/"):
                fresh = Registry()
                collectors.gather(fresh)
                # Copy through the shared registry so /metrics is consistent between scrapes.
                registry.reset()
                for family in fresh._families.values():
                    registry._families[family.name] = family
                self._send(200, registry.render().encode("utf-8"), CONTENT_TYPE)
                return
            if path == "/healthz" and health_snapshot is not None:
                report = health_snapshot()
                body = _json_bytes(report.as_dict())
                self._send(report.http_status(), body, "application/json")
                return
            if path == "/-/healthy":
                self._send(200, b"ok\n", "text/plain; charset=utf-8")
                return
            self._send(404, b"not found\n", "text/plain; charset=utf-8")

        def do_HEAD(self) -> None:  # noqa: N802 - http.server API
            self.do_GET()

    return Handler


def _json_bytes(payload: Any) -> bytes:
    import json

    return (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")


class MetricsServer:
    """Background Prometheus endpoint."""

    def __init__(
        self,
        bind: str = "0.0.0.0",
        port: int = 9464,
        *,
        registry: Registry | None = None,
        collectors: CollectorSet | None = None,
        health_snapshot: Any = None,
    ) -> None:
        self.bind = bind
        self.port = port
        self.registry = registry or Registry()
        self.collectors = collectors or CollectorSet(started_at=0.0)
        self.health_snapshot = health_snapshot
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def address(self) -> tuple[str, int]:
        if self._server is not None:
            host, port = self._server.server_address[:2]
            return str(host), int(port)
        return self.bind, self.port

    def start(self) -> "MetricsServer":
        handler = make_handler(
            self.registry, self.collectors, health_snapshot=self.health_snapshot
        )
        server = ThreadingHTTPServer((self.bind, self.port), handler)
        server.daemon_threads = True
        self._server = server
        thread = threading.Thread(
            target=server.serve_forever, name="self-metrics", kwargs={"poll_interval": 0.2}, daemon=True
        )
        thread.start()
        self._thread = thread
        host, port = self.address
        log.info(
            "metrics endpoint listening",
            extra={"event": "metrics.started", "bind": host, "port": port},
        )
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None
        log.info("metrics endpoint stopped", extra={"event": "metrics.stopped"})

    def __enter__(self) -> "MetricsServer":
        return self.start()

    def __exit__(self, *exc: Any) -> None:
        self.stop()


__all__ = ["MetricsServer", "make_handler"]
