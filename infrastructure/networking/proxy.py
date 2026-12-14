"""SELF egress gateway.

A small, dependency-free HTTP proxy that is the *only* way out of a workspace network namespace.

Supported
---------
* ``CONNECT host:port`` — the TLS/HTTPS case (used by pip, npm, git, curl).
* Absolute-form HTTP requests (``GET http://host/path HTTP/1.1``) — plain HTTP.

Refused, by design
------------------
* Anything not on the allowlist for the workspace's profile.
* Ports outside ``policy.allowed_ports``.
* Any destination whose resolved address is loopback / RFC1918 / link-local (including
  ``169.254.169.254``) / CGNAT / multicast / IPv6 ULA.
* IP literals (they bypass DNS policy).
* Proxy authentication is *not* required because the listener is bound to the workspace's veth gateway
  address, reachable only from that workspace's namespace.

Everything the gateway decides is written to the audit log with workspace, host, address, port and
reason — never with payload bytes.

Design notes
------------
* Thread-per-connection with a hard connection cap per workspace; blocking sockets are fine at this
  scale and keep the implementation auditable.
* Bytes are piped with ``select`` and idle timeouts, so a hung peer cannot pin a thread forever.
* The proxy never terminates TLS and never inspects payloads: it is a policy gate, not an inspector.
"""

from __future__ import annotations

import errno
import select
import socket
import threading
import time
from dataclasses import dataclass, field
from typing import Callable

from ..core.logging import get_logger
from .policy import Decision, PolicyEngine

log = get_logger("networking.proxy")

MAX_HEADER_BYTES = 16 * 1024
PIPE_CHUNK = 65536


@dataclass(slots=True)
class ProxyStats:
    """Counters exposed through the metrics endpoint."""

    connections_total: int = 0
    allowed_total: int = 0
    denied_total: int = 0
    bytes_in_total: int = 0
    bytes_out_total: int = 0
    active: int = 0
    errors_total: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def incr(self, **deltas: int) -> None:
        with self._lock:
            for name, value in deltas.items():
                setattr(self, name, getattr(self, name) + value)

    def as_dict(self) -> dict[str, int]:
        with self._lock:
            return {
                "connections_total": self.connections_total,
                "allowed_total": self.allowed_total,
                "denied_total": self.denied_total,
                "bytes_in_total": self.bytes_in_total,
                "bytes_out_total": self.bytes_out_total,
                "active": self.active,
                "errors_total": self.errors_total,
            }


class EgressGateway:
    """The proxy server.  One instance per host; policy is resolved per workspace."""

    def __init__(
        self,
        *,
        bind: str = "0.0.0.0",
        port: int = 8888,
        policy_for: Callable[[str | None], PolicyEngine],
        audit: Callable[[dict[str, object]], None] | None = None,
        idle_timeout_s: float = 60.0,
        connect_timeout_s: float = 10.0,
        max_connections: int = 256,
        identify: Callable[[str], str | None] | None = None,
    ) -> None:
        self.bind = bind
        self.port = port
        self._policy_for = policy_for
        # Workspace identity for policy decisions: derived from the client's source IP via
        # ``identify`` when supplied (report S-3).  The X-Self-Workspace header is advisory only.
        self._identify = identify
        self._audit = audit or (lambda event: None)
        self.idle_timeout_s = idle_timeout_s
        self.connect_timeout_s = connect_timeout_s
        self.max_connections = max_connections
        self.stats = ProxyStats()
        self._server: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()

    # -- lifecycle ----------------------------------------------------------
    def start(self, *, background: bool = True, bind: str | None = None,
              extra_binds: list[str] | None = None) -> "EgressGateway":
        """Start listening.

        A single socket can serve both the wildcard address *and* each workspace's non-local gateway
        address only if it binds the wildcard; but the workspace namespace has a blackhole route for
        every private range except its own gateway, so traffic destined to ``10.77.x.y`` must be
        accepted **on its own address**.  ``SO_REUSEPORT`` + one socket per address lets the same
        handler serve all of them without a per-workspace server object.
        """
        if bind:
            self.bind = bind
        addresses = [self.bind]
        for extra in extra_binds or []:
            if extra not in addresses:
                addresses.append(extra)
        self._servers: list[socket.socket] = []
        self._bound_addresses: set[str] = set()
        for address in addresses:
            server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except OSError:  # pragma: no cover - older kernels
                pass
            try:
                server.bind((address, self.port))
            except OSError as exc:
                log.error(
                    "cannot bind egress listener",
                    extra={"event": "network.gateway_bind_failed", "address": address,
                           "error": str(exc)},
                )
                server.close()
                continue
            server.listen(128)
            server.settimeout(1.0)
            self._servers.append(server)
            self._bound_addresses.add(address)
        if not self._servers:
            raise OSError(f"could not bind any egress listener on port {self.port}")
        self._server = self._servers[0]
        log.info(
            "egress gateway listening",
            extra={"event": "network.gateway_started", "addresses": addresses,
                   "port": self.port},
        )
        if background:
            for server in self._servers:
                threading.Thread(
                    target=self._accept_loop, args=(server,), name="self-egress", daemon=True
                ).start()
            self._thread = None
        else:
            self._accept_loop(self._servers[0])
        return self

    def add_bind(self, address: str) -> bool:
        """Open an additional listener on a workspace's gateway address at runtime."""
        if address in getattr(self, "_bound_addresses", set()):
            return True
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        except OSError:  # pragma: no cover
            pass
        try:
            server.bind((address, self.port))
        except OSError as exc:
            log.error(
                "cannot bind workspace egress listener",
                extra={"event": "network.gateway_bind_failed", "address": address,
                       "error": str(exc)},
            )
            server.close()
            return False
        server.listen(128)
        server.settimeout(1.0)
        if not hasattr(self, "_servers"):
            self._servers = []
        if not hasattr(self, "_bound_addresses"):
            self._bound_addresses = set()
        self._servers.append(server)
        self._bound_addresses.add(address)
        threading.Thread(target=self._accept_loop, args=(server,), name="self-egress",
                         daemon=True).start()
        return True

    def _accept_loop(self, server: socket.socket) -> None:
        while not self._stop.is_set():
            try:
                client, addr = server.accept()
            except socket.timeout:
                continue
            except OSError as exc:  # pragma: no cover - listener closed
                if exc.errno in (errno.EBADF, errno.EINVAL):
                    break
                raise
            if self.stats.active >= self.max_connections:
                self.stats.incr(denied_total=1, errors_total=1)
                _send_error(client, 503, "connection limit reached")
                client.close()
                continue
            threading.Thread(
                target=self._handle_client, args=(client, addr), daemon=True
            ).start()

    def serve_forever(self) -> None:
        """Serve on the primary listener in the calling thread (blocking)."""
        assert self._server is not None
        self._accept_loop(self._server)

    def stop(self) -> None:
        self._stop.set()
        for server in getattr(self, "_servers", []):
            try:
                server.close()
            except OSError:
                pass
        if self._server is not None:
            try:
                self._server.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=5)
        log.info("egress gateway stopped", extra={"event": "network.gateway_stopped"})

    def __enter__(self) -> "EgressGateway":
        return self.start()

    def __exit__(self, *exc: object) -> bool:
        self.stop()
        return False

    # -- request handling ---------------------------------------------------
    def _handle_client(self, client: socket.socket, addr: tuple[str, int]) -> None:
        self.stats.incr(connections_total=1, active=1)
        workspace = None
        try:
            client.settimeout(self.connect_timeout_s)
            head, leftover = self._read_head(client)
            if not head:
                return
            # Workspace identity.  The X-Self-Workspace header is only a hint: the authoritative
            # source is the TCP client address, because only a workspace's own netns can originate
            # a connection from its allocated subnet (report S-3, S-11).
            workspace = self._resolve_identity(addr[0], _header(head, "x-self-workspace"))
            if workspace is None and self._identify is not None:
                _send_error(client, 403, "connection source is not a workspace gateway address")
                self.stats.incr(denied_total=1)
                self._audit({
                    "event": "proxy.connection_denied", "reason": "unidentified_source",
                    "source_ip": addr[0],
                    "claimed_workspace": _header(head, "x-self-workspace"),
                })
                return
            request_line = head.split(b"\r\n", 1)[0].decode("latin-1", "replace")
            parts = request_line.split()
            if len(parts) < 3:
                _send_error(client, 400, "malformed request line")
                self.stats.incr(denied_total=1)
                return
            method, target, version = parts[0], parts[1], parts[2]

            if method.upper() == "CONNECT":
                self._handle_connect(client, target, workspace, addr)
            else:
                self._handle_plain(client, method, target, version, head, leftover, workspace, addr)
        except (socket.timeout, TimeoutError):
            self.stats.incr(errors_total=1)
        except OSError as exc:
            self.stats.incr(errors_total=1)
            log.debug(
                "proxy connection error",
                extra={"event": "network.connection_error", "error": str(exc),
                       "workspace": workspace},
            )
        finally:
            self.stats.incr(active=-1)
            try:
                client.close()
            except OSError:
                pass

    def _resolve_identity(self, ip: str, claimed: str | None) -> str | None:
        """Decide which workspace a connection belongs to.

        With ``identify`` wired (production), the client's source IP is authoritative and the
        header is cross-checked: a mismatch is a spoofing attempt and fails closed; an
        unidentifiable source is refused outright.  Without ``identify`` (tests, embedded uses)
        the header is trusted as before.
        """
        if self._identify is None:
            return claimed
        identified = self._identify(ip)
        if identified is None:
            log.warning(
                "proxy connection from unidentified source",
                extra={"event": "proxy.unidentified_source", "source_ip": ip,
                       "claimed_workspace": claimed},
            )
            return None
        if claimed and claimed != identified:
            log.warning(
                "proxy workspace header mismatch (possible spoofing)",
                extra={"event": "proxy.identity_mismatch", "source_ip": ip,
                       "claimed_workspace": claimed, "actual_workspace": identified},
            )
            return None
        return identified

    def _read_head(self, client: socket.socket) -> tuple[bytes, bytes]:
        buffer = b""
        while b"\r\n\r\n" not in buffer:
            chunk = client.recv(4096)
            if not chunk:
                return b"", b""
            buffer += chunk
            if len(buffer) > MAX_HEADER_BYTES:
                raise OSError("request header too large")
        head, _, leftover = buffer.partition(b"\r\n\r\n")
        return head, leftover

    def _handle_connect(
        self, client: socket.socket, target: str, workspace: str | None,
        addr: tuple[str, int],
    ) -> None:
        host, port = _split_host_port(target, default_port=443)
        decision = self._policy_for(workspace).evaluate(host, port)
        self._record(decision, workspace, addr)
        if not decision.allowed:
            _send_error(client, 403, decision.reason)
            self.stats.incr(denied_total=1)
            return
        upstream = self._dial(decision)
        if upstream is None:
            return
        try:
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            self.stats.incr(allowed_total=1)
            self._pipe(client, upstream)
        finally:
            upstream.close()

    def _handle_plain(
        self, client: socket.socket, method: str, target: str, version: str,
        head: bytes, leftover: bytes, workspace: str | None, addr: tuple[str, int],
    ) -> None:
        if not target.lower().startswith("http://"):
            _send_error(client, 400, "only absolute-form http:// requests are supported")
            self.stats.incr(denied_total=1)
            return
        without_scheme = target[len("http://"):]
        hostport, _, path = without_scheme.partition("/")
        host, port = _split_host_port(hostport, default_port=80)
        decision = self._policy_for(workspace).evaluate(host, port)
        self._record(decision, workspace, addr)
        if not decision.allowed:
            _send_error(client, 403, decision.reason)
            self.stats.incr(denied_total=1)
            return
        upstream = self._dial(decision)
        if upstream is None:
            return
        try:
            headers = _rewrite_headers(head, host, connection_close=True)
            payload = (
                f"{method} /{path} {version}\r\n".encode("latin-1")
                + headers
                + b"\r\n\r\n"
                + leftover
            )
            upstream.sendall(payload)
            self.stats.incr(allowed_total=1)
            self._pipe(client, upstream)
        finally:
            upstream.close()

    def _dial(self, decision: Decision) -> socket.socket | None:
        """Connect to the *validated* address (never re-resolve: prevents DNS rebinding)."""
        if not decision.address:
            self.stats.incr(errors_total=1)
            return None
        try:
            upstream = socket.create_connection(
                (decision.address, decision.port), timeout=self.connect_timeout_s
            )
            upstream.settimeout(self.idle_timeout_s)
            return upstream
        except OSError as exc:
            self.stats.incr(errors_total=1)
            log.info(
                "upstream connection failed",
                extra={"event": "network.upstream_failed", "host": decision.host,
                       "address": decision.address, "error": str(exc)},
            )
            return None

    # -- plumbing -----------------------------------------------------------
    def _pipe(self, client: socket.socket, upstream: socket.socket) -> None:
        """Bidirectional copy until either side closes or goes idle."""
        sockets = [client, upstream]
        client.settimeout(self.idle_timeout_s)
        while True:
            try:
                readable, _, errored = select.select(sockets, [], sockets, self.idle_timeout_s)
            except (OSError, ValueError):
                return
            if errored:
                return
            if not readable:
                return  # idle timeout
            for src in readable:
                dst = upstream if src is client else client
                try:
                    data = src.recv(PIPE_CHUNK)
                except (OSError, socket.timeout):
                    return
                if not data:
                    return
                try:
                    dst.sendall(data)
                except OSError:
                    return
                if src is client:
                    self.stats.incr(bytes_in_total=len(data))
                else:
                    self.stats.incr(bytes_out_total=len(data))

    def _record(self, decision: Decision, workspace: str | None,
                addr: tuple[str, int]) -> None:
        event = decision.as_event()
        event["workspace"] = workspace
        event["client"] = addr[0] if addr else None
        event["ts"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        try:
            self._audit(event)
        except Exception:  # pragma: no cover - audit must never break egress
            pass
        level = log.info if decision.allowed else log.warning
        level(
            "egress decision",
            extra={
                **event,
                "host": decision.host,
                "port": decision.port,
                "reason": decision.reason,
            },
        )


# ---------------------------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------------------------

def _split_host_port(target: str, *, default_port: int) -> tuple[str, int]:
    target = target.strip()
    if target.startswith("["):  # IPv6 literal
        host, _, rest = target[1:].partition("]")
        port = int(rest.lstrip(":")) if rest.lstrip(":").isdigit() else default_port
        return host, port
    host, sep, port_str = target.partition(":")
    if sep and port_str.isdigit():
        return host, int(port_str)
    return host, default_port


def _header(head: bytes, name: str) -> str | None:
    lowered = name.lower().encode()
    for line in head.split(b"\r\n")[1:]:
        key, _, value = line.partition(b":")
        if key.strip().lower() == lowered:
            return value.strip().decode("latin-1", "replace") or None
    return None


def _rewrite_headers(head: bytes, host: str, *, connection_close: bool) -> bytes:
    """Drop hop-by-hop headers, force ``Connection: close`` and a correct ``Host``."""
    skip = {
        b"proxy-connection", b"connection", b"keep-alive", b"proxy-authenticate",
        b"proxy-authorization", b"te", b"trailer", b"transfer-encoding", b"upgrade",
        b"x-self-workspace",
    }
    lines = head.split(b"\r\n")[1:]
    kept = []
    for line in lines:
        if not line:
            continue
        key = line.partition(b":")[0].strip().lower()
        if key in skip or key == b"host":
            continue
        kept.append(line)
    kept.insert(0, f"Host: {host}".encode("latin-1"))
    if connection_close:
        kept.append(b"Connection: close")
    return b"\r\n".join(kept)


def _send_error(client: socket.socket, status: int, reason: str) -> None:
    reasons = {400: "Bad Request", 403: "Forbidden", 502: "Bad Gateway", 503: "Service Unavailable"}
    body = f"SELF egress gateway: {reason}\n".encode("utf-8")
    head = (
        f"HTTP/1.1 {status} {reasons.get(status, 'Error')}\r\n"
        f"Content-Type: text/plain; charset=utf-8\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n"
        f"X-Self-Egress: denied\r\n\r\n"
    ).encode("latin-1")
    try:
        client.sendall(head + body)
    except OSError:
        pass


__all__ = ["EgressGateway", "ProxyStats"]
