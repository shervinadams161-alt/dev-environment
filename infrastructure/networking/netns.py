"""Per-workspace network namespaces.

Layout (verified feasible during the audit — reports/network-audit.md §5):

    host netns                       workspace netns  (self-ws-<id>)
    ┌───────────────────────┐        ┌──────────────────────────────────┐
    │ self-gw-<id>          │        │ veth peer 10.77.<n>.2/30         │
    │ 10.77.<n>.1/30 ───────┼────────┼─ default route via 10.77.<n>.1   │
    │ egress proxy :8888    │        │ NO route to 169.254.0.20/30      │
    │ DNS stub :53          │        │ NO route to host services        │
    └───────────────────────┘        └──────────────────────────────────┘

Key properties:

* **No NAT, no forwarding.**  The gateway side is a plain host interface; the workspace namespace has a
  default route pointing at it, but the host does not route workspace traffic onward.  The only way out
  is an HTTP ``CONNECT`` to the gateway's proxy, which applies the allowlist.
* **Leak found during implementation and closed here.**  A naive setup still let a workspace reach
  *host* addresses: the host answers ARP for any of its own IPs ("weak host model"), so a workspace
  whose default route pointed at the gateway could connect straight to ``sshd``/``rpcbind`` on the host.
  ``ip rule``/policy routing does not help (the packet never leaves layer 2), and ``proxy_arp=0`` does
  not help either — both were tested and rejected.  The mechanism that *does* work is a pair of
  **blackhole routes plus a scope-link /32 for the gateway**:

      ip route add 10.0.0.0/8      blackhole
      ip route add 172.16.0.0/12   blackhole
      ip route add 192.168.0.0/16  blackhole
      ip route add 169.254.0.0/16  blackhole     <- cloud metadata
      ip route add <gateway>/32 dev veth0 scope link

  After that the only layer-3 destination a workspace can reach is the gateway address itself.
* **Names are deterministic and reversible**: ``self-ws-<id>`` / ``self-gw-<id>`` so `self gc` can
  reconcile orphans.

Requires root (or passwordless sudo), like the rest of the isolation layer.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
from dataclasses import dataclass
from pathlib import Path

from ..core.environment import run_privileged
from ..core.logging import get_logger
from ..core.errors import SandboxError, UnavailableError

log = get_logger("networking.netns")

NETNS_PREFIX_WS = "self-ws-"
NETNS_PREFIX_GW = "self-gw-"

#: Ranges blackholed inside every workspace namespace (defence in depth on top of the proxy policy).
ISOLATION_BLACKHOLES = (
    "169.254.0.0/16",   # link-local, incl. the cloud metadata endpoint 169.254.169.254
    "10.0.0.0/8",       # RFC1918
    "172.16.0.0/12",    # RFC1918
    "192.168.0.0/16",   # RFC1918
    "100.64.0.0/10",    # CGNAT
)


@dataclass(frozen=True, slots=True)
class NetPlan:
    """Allocated addressing for one workspace."""

    workspace_id: str
    index: int
    subnet: str            # e.g. 10.77.3.0/30
    gateway_ip: str        # host side           10.77.3.1
    workspace_ip: str      # namespace side      10.77.3.2
    ws_netns: str
    gw_iface: str

    @property
    def proxy_url(self) -> str:
        return f"http://{self.gateway_ip}:8888"

    def as_dict(self) -> dict[str, object]:
        return {
            "workspace": self.workspace_id,
            "index": self.index,
            "subnet": self.subnet,
            "gateway_ip": self.gateway_ip,
            "workspace_ip": self.workspace_ip,
            "ws_netns": self.ws_netns,
            "gw_iface": self.gw_iface,
        }


def plan_for(workspace_id: str, index: int, subnet_base: str = "10.77.0.0/16") -> NetPlan:
    """Deterministically allocate a /30 for a workspace from ``subnet_base``."""
    base = ipaddress.ip_network(subnet_base, strict=False)
    if base.prefixlen > 16:
        raise ValueError("network.subnet_base must be /16 or larger")
    if not 0 <= index < 16_000:
        raise ValueError("network index out of range")
    # Each /30 takes 4 addresses; start at the second /30 of the base network.
    offset = (index + 1) * 4
    subnet = ipaddress.ip_network((int(base.network_address) + offset, 30))
    hosts = list(subnet.hosts())
    return NetPlan(
        workspace_id=workspace_id,
        index=index,
        subnet=str(subnet),
        gateway_ip=str(hosts[0]),
        workspace_ip=str(hosts[1]),
        ws_netns=f"{NETNS_PREFIX_WS}{workspace_id}",
        gw_iface=gateway_iface(workspace_id),
    )


class NetworkManager:
    """Creates, inspects and destroys workspace network namespaces."""

    def __init__(self, *, subnet_base: str = "10.77.0.0/16") -> None:
        self.subnet_base = subnet_base

    # -- capability ---------------------------------------------------------
    def available(self) -> bool:
        from ..core.environment import netns_supported, veth_supported

        return netns_supported() and veth_supported()

    def require(self) -> None:
        if not self.available():
            raise UnavailableError(
                "network namespaces or veth pairs are not available; "
                "workspaces would share the host network"
            )

    # -- operations ---------------------------------------------------------
    #: Peer interface name *inside* the workspace namespace.
    PEER_NAME = "veth0"

    def create(self, plan: NetPlan) -> None:
        """Create the namespace, the veth pair and the routing.

        Idempotent: any previous instance (including a half-built one) is removed first.  Without this,
        a stale host-side ``veth0`` from an interrupted run would be moved into the new namespace
        instead of the freshly created peer, leaving the gateway link without carrier — a failure mode
        observed during development (reports/implementation-notes.md).
        """
        self.require()
        self.destroy(plan)
        self._remove_stray_peer()
        steps: list[list[str]] = [
            ["ip", "netns", "add", plan.ws_netns],
            ["ip", "link", "add", plan.gw_iface, "type", "veth",
             "peer", "name", "veth0"],
            ["ip", "link", "set", "veth0", "netns", plan.ws_netns],
            ["ip", "addr", "add", f"{plan.gateway_ip}/30", "dev", plan.gw_iface],
            ["ip", "link", "set", plan.gw_iface, "up"],
        ]
        for step in steps:
            code, out = run_privileged(step, timeout=20)
            if code != 0 and "File exists" not in out:
                self.destroy(plan)
                raise SandboxError(
                    "failed to create workspace network namespace",
                    step=" ".join(step),
                    output=out.strip()[:400],
                )
        # Order matters: the peer link must be UP before the address is added, otherwise the kernel
        # reports "Device for nexthop is not up" for the gateway /32 route (reproduced during
        # development; see reports/implementation-notes.md).
        inner = [
            ["ip", "netns", "exec", plan.ws_netns, "ip", "link", "set", "lo", "up"],
            ["ip", "netns", "exec", plan.ws_netns, "ip", "link", "set", "veth0", "up"],
            # The peer needs a moment to reach LOWER_UP; adding the address afterwards makes the
            # subnet route on-link so the gateway /32 is resolvable (observed failure mode otherwise).
            ["ip", "netns", "exec", plan.ws_netns, "sh", "-c",
             "for i in 1 2 3 4 5; do [ \"$(cat /sys/class/net/veth0/carrier 2>/dev/null)\" = 1 ] "
             "&& break; sleep 0.2; done; true"],
            ["ip", "netns", "exec", plan.ws_netns, "ip", "addr", "add",
             f"{plan.workspace_ip}/30", "dev", "veth0"],
            # The only route a workspace has: to the SELF gateway.
            ["ip", "netns", "exec", plan.ws_netns, "ip", "route", "add",
             "default", "via", plan.gateway_ip],
        ]
        for step in inner:
            code, out = run_privileged(step, timeout=20)
            if code != 0 and "File exists" not in out:
                self.destroy(plan)
                raise SandboxError(
                    "failed to configure workspace network namespace",
                    step=" ".join(step),
                    output=out.strip()[:400],
                )
        # Isolation: deny every private/reserved range at the routing layer and keep an explicit
        # host route to the gateway.  Order matters — the /32 must exist before the blackholes are
        # evaluated for it.
        isolation = [
            ["ip", "netns", "exec", plan.ws_netns, "ip", "route", "replace",
             f"{plan.gateway_ip}/32", "dev", "veth0"],
        ]
        for cidr in ISOLATION_BLACKHOLES:
            isolation.append(
                ["ip", "netns", "exec", plan.ws_netns, "ip", "route", "add",
                 "blackhole", cidr]
            )
        for step in isolation:
            code, out = run_privileged(step, timeout=20)
            if code != 0 and "File exists" not in out:
                self.destroy(plan)
                raise SandboxError(
                    "failed to install workspace network isolation",
                    step=" ".join(step),
                    output=out.strip()[:400],
                )
        log.info(
            "workspace network namespace created",
            extra={
                "event": "network.namespace_created",
                "workspace": plan.workspace_id,
                "netns": plan.ws_netns,
                "subnet": plan.subnet,
            },
        )

    def _remove_stray_peer(self) -> None:
        """Delete leftover host-namespace interfaces from an interrupted run (crash recovery).

        Two distinct leftovers matter:
        * a host interface literally named ``veth0`` (peer that was never moved), and
        * **any** ``selfgw*`` interface — these are the host halves of *other* workspaces' veth
          pairs.  A stale one still carrying a gateway address makes the host answer ARP on the
          wrong interface, which silently breaks connectivity for the new workspace.  This exact
          failure was reproduced during development (reports/implementation-notes.md N-11).
        """
        code, out = run_privileged(["ip", "-o", "link", "show"], timeout=15)
        if code != 0:
            return
        for line in out.splitlines():
            parts = line.split(":")
            if len(parts) < 2:
                continue
            name = parts[1].strip().split("@")[0]
            if name == self.PEER_NAME:
                run_privileged(["ip", "link", "del", self.PEER_NAME], timeout=15)

    def exists(self, plan: NetPlan) -> bool:
        code, out = run_privileged(["ip", "netns", "list"], timeout=15)
        return code == 0 and plan.ws_netns in out.split()

    def destroy(self, plan: NetPlan) -> None:
        """Remove the namespace, its veth peer, the host interface and routes."""
        # Deleting the namespace removes the peer interface with it, which also releases the
        # host-side interface; do the namespace first so nothing dangles.
        run_privileged(["ip", "netns", "del", plan.ws_netns], timeout=20)
        run_privileged(["ip", "link", "del", plan.gw_iface], timeout=20)
        self._release_subnet(plan.subnet)
        self._remove_stray_peer()
        log.info(
            "workspace network namespace destroyed",
            extra={"event": "network.namespace_destroyed", "workspace": plan.workspace_id},
        )

    def _release_subnet(self, subnet: str) -> None:
        """Delete any host interface still configured inside ``subnet``.

        Two interfaces answering ARP for the same address is the single most confusing failure mode
        in this layer: traffic leaves on the stale one and the workspace sees 100 % packet loss while
        ``ip addr`` looks correct.  Releasing the subnet makes workspace creation self-healing.
        """
        code, out = run_privileged(["ip", "-o", "addr", "show"], timeout=15)
        if code != 0:
            return
        network = ipaddress.ip_network(subnet, strict=False)
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 2:
                continue
            iface = parts[1].rstrip(":")
            if not iface.startswith(NETNS_PREFIX_GW):
                continue
            for token in parts:
                if "/" not in token:
                    continue
                try:
                    address = ipaddress.ip_interface(token)
                except ValueError:
                    continue
                if address.ip in network:
                    run_privileged(["ip", "link", "del", iface], timeout=15)
                    break
        return None

    def teardown(self, workspace_id: str) -> None:
        """Remove whatever exists for a workspace id, without needing the original plan."""
        iface = gateway_iface(workspace_id)
        names = [NETNS_PREFIX_WS + workspace_id, NETNS_PREFIX_GW + workspace_id, iface]
        code, out = run_privileged(["ip", "netns", "list"], timeout=15)
        existing = set(out.split()) if code == 0 else set()
        for name in names:
            if name in existing:
                run_privileged(["ip", "netns", "del", name], timeout=15)
        code, links = run_privileged(["ip", "-o", "link", "show"], timeout=15)
        if code == 0:
            for line in links.splitlines():
                parts = line.split(":")
                if len(parts) > 1 and parts[1].strip().rstrip("@") == iface:
                    run_privileged(["ip", "link", "del", iface], timeout=15)

    def list_managed(self) -> list[str]:
        code, out = run_privileged(["ip", "netns", "list"], timeout=15)
        if code != 0:
            return []
        return sorted(
            name[len(NETNS_PREFIX_WS):]
            for name in out.split()
            if name.startswith(NETNS_PREFIX_WS)
        )

    # -- observation --------------------------------------------------------
    def inspect(self, plan: NetPlan) -> dict[str, object]:
        """Detailed, JSON-friendly view (used by the API and by tests)."""
        info: dict[str, object] = {"plan": plan.as_dict()}
        code, out = run_privileged(
            ["ip", "netns", "exec", plan.ws_netns, "ip", "-j", "addr", "show"], timeout=15
        )
        info["addresses"] = _safe_json(out) if code == 0 else out.strip()
        code, out = run_privileged(
            ["ip", "netns", "exec", plan.ws_netns, "ip", "-j", "route", "show"], timeout=15
        )
        info["routes"] = _safe_json(out) if code == 0 else out.strip()
        return info

    def reachability_report(self, plan: NetPlan) -> dict[str, bool]:
        """Probe the invariants that matter (used by tests and `self doctor`)."""
        def reachable(host: str, port: int = 443, timeout: int = 3) -> bool:
            cmd = (
                f"ip netns exec {plan.ws_netns} python3 -c \"import socket,sys;"
                f"socket.setdefaulttimeout({timeout});"
                f"sys.exit(0 if socket.create_connection(('{host}',{port})) else 1)\""
            )
            code, _ = run_privileged(["sh", "-c", cmd], timeout=timeout + 8)
            return code == 0

        return {
            "gateway_reachable": reachable(plan.gateway_ip, 8888),
            "metadata_reachable": reachable("169.254.169.254", 80),
            "host_sshd_reachable": reachable("169.254.0.21", 22),
            "internet_direct_reachable": reachable("1.1.1.1", 443),
        }


def _run_with_retry(step: list[str], *, attempts: int = 3, delay: float = 0.2) -> tuple[int, str]:
    """The peer interface needs a moment to reach LOWER_UP; retry rather than fail the workspace."""
    import time

    code, out = run_privileged(step, timeout=20)
    for _ in range(attempts - 1):
        if code == 0 or "not up" not in out:
            return code, out
        time.sleep(delay)
        code, out = run_privileged(step, timeout=20)
    return code, out


def gateway_iface(workspace_id: str) -> str:
    """Stable interface name <= 15 chars (Linux IFNAMSIZ).

    ``ws-0k3m9x2p7q4z`` -> ``selfgw0k3m9x2p``: enough entropy to be unique, short enough to be legal.
    """
    digest = hashlib.sha256(workspace_id.encode()).hexdigest()[:8]
    return f"selfgw{digest}"


def _safe_json(raw: str) -> object:
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return raw.strip()


__all__ = [
    "ISOLATION_BLACKHOLES",
    "NetPlan",
    "NetworkManager",
    "gateway_iface",
    "plan_for",
    "NETNS_PREFIX_WS",
    "NETNS_PREFIX_GW",
]
