"""Egress policy: which destinations a workspace may reach.

Two independent layers, both enforced in code (never in a config file alone):

1. **Address-class denial.**  Loopback, RFC1918, link-local (including the cloud metadata address
   ``169.254.169.254``), CGNAT, multicast, unspecified and IPv6 ULA/link-local are refused *after*
   resolution, so DNS tricks and literal IPs are both covered.  The audited environment showed the
   metadata endpoint answering requests from inside the sandbox (reports/network-audit.md PP-5), which is
   exactly what this layer exists to stop.

2. **Host allowlist.**  A workspace may only reach hosts allowed by *both* its profile and the global
   list (intersection).  Matching is suffix-based on label boundaries so ``evilpypi.org`` does not match
   ``pypi.org``.

Every decision carries a reason string that ends up in the audit log.
"""

from __future__ import annotations

import ipaddress
import socket
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Iterator

from ..core.errors import ConfigError, NetworkPolicyError
from ..core.logging import get_logger

log = get_logger("networking.policy")

#: Networks that can never be reached from a workspace, regardless of configuration.
DENIED_NETWORKS = tuple(
    ipaddress.ip_network(net)
    for net in (
        "0.0.0.0/8",          # "this" network
        "10.0.0.0/8",         # RFC1918
        "100.64.0.0/10",      # CGNAT
        "127.0.0.0/8",        # loopback
        "169.254.0.0/16",     # link-local ** includes 169.254.169.254 cloud metadata **
        "172.16.0.0/12",      # RFC1918
        "192.0.0.0/24",       # IETF protocol assignments
        "192.168.0.0/16",     # RFC1918
        "198.18.0.0/15",      # benchmarking
        "224.0.0.0/4",        # multicast
        "240.0.0.0/4",        # reserved
        "::/128",
        "::1/128",
        "fc00::/7",           # IPv6 unique-local
        "fe80::/10",          # IPv6 link-local
        "ff00::/8",           # IPv6 multicast
    )
)

#: Ports a workspace may connect to.  Anything else is refused: egress is for package managers,
#: forges and APIs, not for arbitrary services.
DEFAULT_ALLOWED_PORTS = (80, 443, 22, 9418)


@dataclass(frozen=True, slots=True)
class Decision:
    """The outcome of a policy evaluation."""

    allowed: bool
    reason: str
    host: str
    port: int
    address: str | None = None
    matched_rule: str | None = None

    def as_event(self) -> dict[str, object]:
        return {
            "event": "network.allow" if self.allowed else "network.deny",
            "host": self.host,
            "port": self.port,
            "address": self.address,
            "reason": self.reason,
            "rule": self.matched_rule,
        }


@dataclass(slots=True)
class Allowlist:
    """Global and per-profile host allowlists loaded from TOML."""

    global_allow: tuple[str, ...] = ()
    profiles: dict[str, tuple[str, ...]] = field(default_factory=dict)
    source: Path | None = None

    @staticmethod
    def load(path: Path | None) -> "Allowlist":
        if path is None or not path.exists():
            log.warning(
                "egress allowlist not found; denying all egress",
                extra={"event": "network.allowlist_missing", "path": str(path)},
            )
            return Allowlist()
        try:
            with path.open("rb") as handle:
                raw = tomllib.load(handle)
        except (OSError, tomllib.TOMLDecodeError) as exc:
            raise ConfigError(f"cannot read egress allowlist {path}: {exc}") from exc

        global_allow = tuple(
            _normalise(h) for h in (raw.get("global", {}).get("allow") or []) if str(h).strip()
        )
        profiles: dict[str, tuple[str, ...]] = {}
        for name, section in (raw.get("profiles") or {}).items():
            if not isinstance(section, dict):
                continue
            profiles[str(name)] = tuple(
                _normalise(h) for h in (section.get("allow") or []) if str(h).strip()
            )
        _reject_private_entries(global_allow, path)
        return Allowlist(global_allow=global_allow, profiles=profiles, source=path)

    def effective(self, profile: str | None) -> tuple[str, ...]:
        """Intersection of the global list and the profile list (or the global list alone)."""
        if not profile or profile not in self.profiles:
            return self.global_allow
        profile_hosts = self.profiles[profile]
        return tuple(h for h in profile_hosts if h in self.global_allow)

    def describe(self) -> dict[str, object]:
        return {
            "source": str(self.source) if self.source else None,
            "global_allowed": list(self.global_allow),
            "profiles": {k: list(v) for k, v in sorted(self.profiles.items())},
        }


def _normalise(host: str) -> str:
    return host.strip().lower().rstrip(".")


def _canonical_ip(value: str) -> str | None:
    """Return the canonical IP literal for ``value`` if it *is* an IP in any accepted form.

    Numeric evasion spellings (``2130706433``, ``0x7f000001``, ``127.1``), bracketed IPv6,
    IPv4-mapped IPv6 (``::ffff:127.0.0.1``) and NAT64 (``64:ff9b::127.0.0.1``) all collapse to a
    single canonical spelling so deny checks cannot be evaded by re-spelling the same address
    (report S-4).
    """
    v = value.strip()
    if v.startswith("[") and v.endswith("]"):
        v = v[1:-1]
    try:
        return socket.inet_ntoa(socket.inet_aton(v))
    except OSError:
        pass
    try:
        addr = ipaddress.ip_address(v)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address):
        mapped = addr.ipv4_mapped
        if mapped is not None:
            return str(mapped)
        if addr.packed[:12] == bytes.fromhex("0064ff9b0000000000000000"):  # NAT64 well-known prefix
            return socket.inet_ntoa(addr.packed[12:])
    return str(addr)


def _reject_private_entries(hosts: Iterable[str], path: Path) -> None:
    """A literal private IP in the allowlist is a configuration error, not a permission."""
    for host in hosts:
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            continue
        if any(addr in net for net in DENIED_NETWORKS):
            raise ConfigError(
                f"egress allowlist {path} contains a private/reserved address {host!r}; "
                "these are denied unconditionally and must not be listed"
            )


def host_matches(host: str, allowed: Iterable[str]) -> str | None:
    """Return the matching allowlist entry, or ``None``.  Suffix match on label boundaries."""
    host = _normalise(host)
    for entry in allowed:
        entry = _normalise(entry)
        if entry.startswith("*."):
            suffix = entry[2:]
            if host == suffix or host.endswith("." + suffix):
                return entry
            continue
        if host == entry or host.endswith("." + entry):
            return entry
    return None


class PolicyEngine:
    """Evaluates egress requests for a workspace."""

    def __init__(
        self,
        allowlist: Allowlist,
        *,
        allow_all: bool = False,
        allow_private: bool = False,
        allowed_ports: Iterable[int] = DEFAULT_ALLOWED_PORTS,
        resolver: "Resolver | None" = None,
    ) -> None:
        self.allowlist = allowlist
        self.allow_all = allow_all
        self.allow_private = allow_private
        self.allowed_ports = frozenset(int(p) for p in allowed_ports)
        self._resolver = resolver or SystemResolver()
        if allow_all:
            log.warning(
                "egress allowlist disabled by configuration",
                extra={"event": "network.allow_all_enabled"},
            )

    # -- checks -------------------------------------------------------------
    def check_address(self, address: str) -> Decision | None:
        """Refuse private/reserved destinations.  Returns a denial Decision or None."""
        value = _canonical_ip(address) or address
        try:
            addr = ipaddress.ip_address(value)
        except ValueError:
            return Decision(False, "unparseable address", host=address, port=0, address=address)
        for net in DENIED_NETWORKS:
            if addr.version == net.version and addr in net:
                if self.allow_private and _is_private(net):
                    return None
                return Decision(
                    allowed=False,
                    reason=f"destination {value} is in denied network {net}",
                    host=str(addr),
                    port=0,
                    address=value,
                    matched_rule=str(net),
                )
        return None

    def resolve(self, host: str, port: int) -> str:
        """Resolve ``host`` and ensure the selected address is not in a denied network."""
        if not host:
            raise NetworkPolicyError("empty destination host")
        try:
            infos = self._resolver.resolve(host, port)
        except OSError as exc:
            raise NetworkPolicyError(f"cannot resolve {host!r}: {exc}", host=host) from exc
        if not infos:
            raise NetworkPolicyError(f"{host!r} did not resolve", host=host)
        last_reason = "no usable address"
        for family, address in infos:
            denial = self.check_address(address)
            if denial is None:
                return address
            last_reason = denial.reason
        raise NetworkPolicyError(
            f"{host!r} resolves only to denied addresses ({last_reason})", host=host
        )

    def evaluate(self, host: str, port: int, *, profile: str | None = None) -> Decision:
        """Full evaluation: port, address class, allowlist."""
        if port not in self.allowed_ports:
            return Decision(
                False, f"port {port} is not in the allowed set {sorted(self.allowed_ports)}",
                host=host, port=port,
            )
        # Canonicalise any IP spelling first so numeric evasion forms ("2130706433", "0x7f000001",
        # "127.1", "[::1]", "::ffff:127.0.0.1") take the IP-literal path below (report S-4).
        canonical = _canonical_ip(host)
        if canonical is not None:
            host = canonical
        # A literal IP is checked directly (and can never be allowlisted).
        try:
            literal = str(ipaddress.ip_address(host))
        except ValueError:
            literal = ""
        if literal:
            denial = self.check_address(literal)
            if denial is not None:
                return Decision(denial.allowed, denial.reason, host, port, address=literal,
                                matched_rule=denial.matched_rule)
            if not self.allow_all:
                return Decision(False, "IP literals are not allowed; use a hostname",
                                host, port, address=literal)
            return Decision(True, "allow_all enabled", host, port, address=literal)

        allowed_hosts = self.allowlist.effective(profile)
        if not self.allow_all:
            matched = host_matches(host, allowed_hosts)
            if matched is None:
                return Decision(
                    False,
                    f"{host!r} is not in the egress allowlist for profile {profile or 'base'!r}",
                    host, port,
                )
        else:
            matched = "*"

        try:
            address = self.resolve(host, port)
        except NetworkPolicyError as exc:
            return Decision(False, str(exc), host, port)
        return Decision(True, "allowed", host, port, address=address, matched_rule=matched)


def _is_private(net: "ipaddress.IPv4Network | ipaddress.IPv6Network") -> bool:
    return (
        net.is_private or net.is_loopback or net.is_link_local or net.is_reserved
        or net.is_multicast
    )


class Resolver:
    """Minimal resolver interface (swappable for a stub-DNS-backed implementation)."""

    def resolve(self, host: str, port: int) -> list[tuple[int, str]]:  # pragma: no cover
        raise NotImplementedError


class SystemResolver(Resolver):
    """Uses the platform resolver (``getaddrinfo``)."""

    def __init__(self, timeout: float = 5.0) -> None:
        self.timeout = timeout

    def resolve(self, host: str, port: int) -> list[tuple[int, str]]:
        previous = socket.getdefaulttimeout()
        socket.setdefaulttimeout(self.timeout)
        try:
            infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
        finally:
            socket.setdefaulttimeout(previous)
        seen: set[tuple[int, str]] = set()
        out: list[tuple[int, str]] = []
        for family, _type, _proto, _canon, sockaddr in infos:
            addr = sockaddr[0]
            key = (family, addr)
            if key in seen:
                continue
            seen.add(key)
            out.append((family, addr))
        return out


class StaticResolver(Resolver):
    """Deterministic resolver for tests."""

    def __init__(self, mapping: dict[str, list[str]] | None = None) -> None:
        self.mapping = {k.lower(): v for k, v in (mapping or {}).items()}
        self.queries: list[str] = []

    def resolve(self, host: str, port: int) -> list[tuple[int, str]]:
        self.queries.append(host)
        addresses = self.mapping.get(host.lower())
        if addresses is None:
            raise socket.gaierror(f"unknown host {host!r} (test resolver)")
        out = []
        for addr in addresses:
            family = socket.AF_INET6 if ":" in addr else socket.AF_INET
            out.append((family, addr))
        return out


__all__ = [
    "Allowlist",
    "Decision",
    "PolicyEngine",
    "Resolver",
    "SystemResolver",
    "StaticResolver",
    "host_matches",
    "DENIED_NETWORKS",
    "DEFAULT_ALLOWED_PORTS",
]
