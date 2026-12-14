"""Workspace DNS policy.

The audited sandbox resolves through a single provider-configured resolver (``8.8.8.8``) and a
workspace in its own network namespace has no resolver at all.  Two problems follow:

1. Toolchains need DNS to work, but
2. unrestricted DNS is a data-exfiltration channel and a way to reach hosts the egress allowlist
   would block.

This module provides a small stub resolver that:

* binds inside the workspace's network namespace (or on the gateway address),
* forwards **only** names permitted by the egress policy,
* answers ``NXDOMAIN`` for everything else, so a blocked name fails fast and legibly,
* resolves through the *host* resolver (the workspace has no route to the outside),
* logs every query decision as a structured audit event.

The implementation speaks DNS directly (UDP, A/AAAA/CNAME, cached) so it needs no dependency.  It is
deliberately minimal: it is a policy gate, not a general-purpose recursive resolver.
"""

from __future__ import annotations

import socket
import struct
import threading
import time
from dataclasses import dataclass, field
from typing import Callable

from ..core.logging import get_logger
from .policy import PolicyEngine, host_matches

log = get_logger("networking.dns")

DNS_PORT = 53
TYPE_A = 1
TYPE_AAAA = 28
TYPE_CNAME = 5
RCODE_NOERROR = 0
RCODE_NXDOMAIN = 3
RCODE_REFUSED = 5


@dataclass(slots=True)
class DnsStats:
    queries_total: int = 0
    allowed_total: int = 0
    refused_total: int = 0
    cache_hits: int = 0
    upstream_errors: int = 0
    cache_size: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def incr(self, **deltas: int) -> None:
        with self._lock:
            for key, value in deltas.items():
                setattr(self, key, getattr(self, key) + value)

    def as_dict(self) -> dict[str, int]:
        with self._lock:
            return {
                "queries_total": self.queries_total,
                "allowed_total": self.allowed_total,
                "refused_total": self.refused_total,
                "cache_hits": self.cache_hits,
                "upstream_errors": self.upstream_errors,
                "cache_entries": self.cache_size,
            }


class StubResolver:
    """Policy-enforcing DNS forwarder.

    ``policy_for(workspace)`` supplies the allowlist; ``upstream`` is a ``(host, port)`` pair the
    *host* resolver is reachable from (``8.8.8.8:53`` in this environment).
    """

    def __init__(
        self,
        *,
        policy_for: Callable[[str | None], PolicyEngine],
        bind: str = "0.0.0.0",
        port: int = DNS_PORT,
        upstream: tuple[str, int] = ("8.8.8.8", 53),
        audit: Callable[[dict[str, object]], None] | None = None,
        ttl_s: int = 60,
        timeout_s: float = 3.0,
    ) -> None:
        self._policy_for = policy_for
        self.bind = bind
        self.port = port
        self.upstream = upstream
        self._audit = audit or (lambda event: None)
        self.ttl_s = ttl_s
        self.timeout_s = timeout_s
        self.stats = DnsStats()
        self._cache: dict[tuple[str, int], tuple[float, bytes]] = {}
        self._cache_lock = threading.Lock()
        self._socket: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()

    # -- lifecycle ----------------------------------------------------------
    def start(self) -> "StubResolver":
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.bind, self.port))
        sock.settimeout(1.0)
        self._socket = sock
        self._thread = threading.Thread(target=self._serve, name="self-dns", daemon=True)
        self._thread.start()
        log.info(
            "stub resolver listening",
            extra={"event": "network.dns_started", "bind": self.bind, "port": self.port,
                   "upstream": f"{self.upstream[0]}:{self.upstream[1]}"},
        )
        return self

    def stop(self) -> None:
        self._stop.set()
        if self._socket is not None:
            try:
                self._socket.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=3)
        log.info("stub resolver stopped", extra={"event": "network.dns_stopped"})

    def __enter__(self) -> "StubResolver":
        return self.start()

    def __exit__(self, *exc: object) -> bool:
        self.stop()
        return False

    # -- serving ------------------------------------------------------------
    def _serve(self) -> None:
        assert self._socket is not None
        while not self._stop.is_set():
            try:
                data, addr = self._socket.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                response = self.handle_query(data, workspace=None)
            except Exception as exc:  # pragma: no cover - never crash the resolver
                log.warning(
                    "dns handler error",
                    extra={"event": "network.dns_error", "error": str(exc)},
                )
                continue
            if response:
                try:
                    self._socket.sendto(response, addr)
                except OSError:
                    pass

    # -- query handling -----------------------------------------------------
    def handle_query(self, data: bytes, *, workspace: str | None) -> bytes | None:
        """Process one DNS message.  Also used directly by tests."""
        self.stats.incr(queries_total=1)
        try:
            name, qtype, question_end = _parse_question(data)
        except ValueError:
            self.stats.incr(refused_total=1)
            return _error_response(data, RCODE_REFUSED) if data else None

        policy = self._policy_for(workspace)
        allowed = policy.allowlist.effective(workspace)
        matched = host_matches(name, allowed) if not policy.allow_all else "*"

        cache_key = (name.lower(), qtype)
        if matched is None:
            self.stats.incr(refused_total=1)
            self._record(workspace, name, qtype, False, "not in allowlist")
            return _error_response(data, RCODE_NXDOMAIN)

        cached = self._cache_get(cache_key)
        if cached is not None:
            self.stats.incr(cache_hits=1, allowed_total=1)
            self._record(workspace, name, qtype, True, "cache hit", matched)
            return _rewrite_response(cached, data)

        upstream_response = self._forward(data)
        if upstream_response is None:
            self.stats.incr(upstream_errors=1)
            return _error_response(data, RCODE_REFUSED)

        # Enforce the address-class policy on the answers, not just on the name.
        for address in _extract_addresses(upstream_response):
            denial = policy.check_address(address)
            if denial is not None:
                self.stats.incr(refused_total=1)
                self._record(workspace, name, qtype, False,
                             f"answer {address} is denied: {denial.reason}", matched)
                return _error_response(data, RCODE_NXDOMAIN)

        self._cache_put(cache_key, upstream_response)
        self.stats.incr(allowed_total=1)
        self._record(workspace, name, qtype, True, "forwarded", matched)
        return upstream_response

    def _forward(self, query: bytes) -> bytes | None:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(self.timeout_s)
                sock.sendto(query, self.upstream)
                response, _ = sock.recvfrom(4096)
                return response
        except OSError as exc:
            log.warning(
                "dns upstream failure",
                extra={"event": "network.dns_upstream_failed", "error": str(exc),
                       "upstream": self.upstream[0]},
            )
            return None

    # -- cache --------------------------------------------------------------
    def _cache_get(self, key: tuple[str, int]) -> bytes | None:
        with self._cache_lock:
            entry = self._cache.get(key)
            if entry is None:
                return None
            expires, payload = entry
            if expires < time.time():
                self._cache.pop(key, None)
                return None
            return payload

    def _cache_put(self, key: tuple[str, int], payload: bytes) -> None:
        with self._cache_lock:
            if len(self._cache) > 512:
                self._cache.clear()
            self._cache[key] = (time.time() + self.ttl_s, payload)
            self.stats.cache_size = len(self._cache)

    # -- audit --------------------------------------------------------------
    def _record(
        self, workspace: str | None, name: str, qtype: int, allowed: bool,
        reason: str, rule: str | None = None,
    ) -> None:
        event = {
            "event": "network.dns_allow" if allowed else "network.dns_refuse",
            "workspace": workspace,
            "name": name,
            "qtype": qtype,
            "reason": reason,
            "rule": rule,
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        try:
            self._audit(event)
        except Exception:  # pragma: no cover
            pass
        level = log.info if allowed else log.warning
        level("dns decision", extra=event)


# ---------------------------------------------------------------------------------------------
# wire format helpers (minimal, RFC 1035)
# ---------------------------------------------------------------------------------------------

def _parse_question(data: bytes) -> tuple[str, int, int]:
    if len(data) < 12:
        raise ValueError("message too short")
    offset = 12
    labels: list[str] = []
    while True:
        if offset >= len(data):
            raise ValueError("truncated name")
        length = data[offset]
        offset += 1
        if length == 0:
            break
        if length & 0xC0:
            raise ValueError("compression in question is not supported")
        labels.append(data[offset:offset + length].decode("latin-1"))
        offset += length
        if offset > 253:
            raise ValueError("name too long")
    if offset + 4 > len(data):
        raise ValueError("truncated question")
    qtype = struct.unpack(">H", data[offset:offset + 2])[0]
    return ".".join(labels), qtype, offset + 4


def _error_response(query: bytes, rcode: int) -> bytes | None:
    if len(query) < 12:
        return None
    flags = 0x8000 | (rcode & 0x0F)  # QR=1, copy RD off for simplicity
    header = query[:2] + struct.pack(">HHHHH", flags, 0, 0, 0, 0)
    return header


def _rewrite_response(cached: bytes, query: bytes) -> bytes:
    """Reuse a cached answer but keep the client's transaction id and question."""
    if len(cached) < 12 or len(query) < 12:
        return cached
    return query[:2] + cached[2:]


def _extract_addresses(response: bytes) -> list[str]:
    """Collect A/AAAA record addresses from a DNS response (defensive parser)."""
    out: list[str] = []
    try:
        qdcount, ancount = struct.unpack(">HH", response[4:8])
        offset = 12
        for _ in range(qdcount):
            while True:
                length = response[offset]
                offset += 1
                if length == 0:
                    break
                if length & 0xC0:
                    offset += 1
                    break
                offset += length
            offset += 4
        for _ in range(ancount):
            # name (possibly compressed)
            while True:
                length = response[offset]
                if length & 0xC0:
                    offset += 2
                    break
                offset += 1
                if length == 0:
                    break
                offset += length
            rtype, _rclass, _ttl, rdlength = struct.unpack(">HHIH", response[offset:offset + 10])
            offset += 10
            rdata = response[offset:offset + rdlength]
            offset += rdlength
            if rtype == TYPE_A and rdlength == 4:
                out.append(socket.inet_ntoa(rdata))
            elif rtype == TYPE_AAAA and rdlength == 16:
                out.append(socket.inet_ntop(socket.AF_INET6, rdata))
    except (struct.error, IndexError, ValueError):  # pragma: no cover - malformed upstream data
        return out
    return out


__all__ = ["StubResolver", "DnsStats", "DNS_PORT"]
