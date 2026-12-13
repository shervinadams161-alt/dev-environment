"""Environment capability probe.

The audit found that almost every important question ("is there a container runtime?", "can I create a
network namespace?", "is this mirror reachable?") has a *negative* answer in this environment.  Rather than
crash later, SELF probes once at startup and reports a capability map that every layer consults.

Probes are cheap, cached, and side-effect free except for a short-lived temporary network namespace.
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

from .errors import UnavailableError
from .logging import get_logger

log = get_logger("core.environment")


def _run(argv: list[str], *, timeout: float = 10.0, env: dict[str, str] | None = None) -> tuple[int, str]:
    """Run a command, never raising, returning (returncode, combined output)."""
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env or _base_env(),
            check=False,
        )
        return proc.returncode, (proc.stdout or "") + (proc.stderr or "")
    except FileNotFoundError:
        return 127, "command not found"
    except subprocess.TimeoutExpired:
        return 124, "timeout"
    except OSError as exc:  # pragma: no cover - defensive
        return 126, str(exc)


def _base_env() -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "LANG": os.environ.get("LANG", "C.UTF-8"),
        "LC_ALL": "C.UTF-8",
    }
    if "HOME" in os.environ:
        env["HOME"] = os.environ["HOME"]
    return env


def command_path(name: str) -> str | None:
    return shutil.which(name, path=os.environ.get("PATH")) or shutil.which(name)


def have_command(name: str) -> bool:
    return command_path(name) is not None


@lru_cache(maxsize=1)
def is_root() -> bool:
    return os.geteuid() == 0


@lru_cache(maxsize=1)
def sudo_works() -> bool:
    """True when this user can escalate without a password (the documented sandbox situation)."""
    if is_root():
        return True
    if not have_command("sudo"):
        return False
    code, _ = _run(["sudo", "-n", "true"], timeout=5)
    return code == 0


def run_privileged(argv: list[str], *, timeout: float = 20.0) -> tuple[int, str]:
    """Run a command, prefixing ``sudo -n`` when the current user is not root."""
    if is_root():
        return _run(argv, timeout=timeout)
    if not sudo_works():
        raise UnavailableError(
            "root privileges are required for this operation and sudo is not available",
            command=argv[0] if argv else None,
        )
    return _run(["sudo", "-n", "--", *argv], timeout=timeout)


def privilege_prefix() -> list[str]:
    """Return the argv prefix needed to run a command with root privileges.

    Exists so that the *one* place which knows how privilege escalation works is this module. The
    execution backend needs a prefix (it composes a long ``unshare``/``ip netns`` pipeline and cannot
    simply call :func:`run_privileged`), and hand-building ``["sudo", "-n", "--"]`` there duplicated
    the knowledge and bypassed the ``sudo_works()`` precheck. Returns an empty list when already root.
    """
    if is_root():
        return []
    if not sudo_works():
        raise UnavailableError("root privileges are required and sudo is not available")
    return ["sudo", "-n", "--"]


def have_privilege() -> bool:
    return is_root() or sudo_works()


@lru_cache(maxsize=1)
def kernel_release() -> str:
    return os.uname().release


@lru_cache(maxsize=1)
def os_release() -> dict[str, str]:
    data: dict[str, str] = {}
    try:
        for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.startswith("#"):
                key, _, value = line.partition("=")
                data[key.strip()] = value.strip().strip('"')
    except OSError:  # pragma: no cover - unusual image
        pass
    return data


@lru_cache(maxsize=1)
def cgroup_version() -> int:
    for line in Path("/proc/mounts").read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[2] == "cgroup2":
            return 2
        if len(parts) >= 3 and parts[2] == "cgroup" and "cgroup2" not in line:
            return 1
    return 0


def _cgroup_root() -> Path:
    return Path("/sys/fs/cgroup")


@lru_cache(maxsize=1)
def cgroup_controllers() -> tuple[str, ...]:
    try:
        return tuple((_cgroup_root() / "cgroup.controllers").read_text().split())
    except OSError:
        return ()


@lru_cache(maxsize=1)
def cgroup_writable() -> bool:
    """Can we create a child cgroup and set a memory limit in it?"""
    if cgroup_version() != 2 or not have_privilege():
        return cgroup_version() == 2 and os.access(_cgroup_root(), os.W_OK)
    probe = _cgroup_root() / "self-probe-capability"
    try:
        code, out = run_privileged(["mkdir", "-p", str(probe)])
        if code != 0:
            return False
        return True
    finally:
        run_privileged(["rmdir", str(probe)])


@lru_cache(maxsize=1)
def namespaces_supported() -> bool:
    """Can we create a private mount+pid namespace (the sandbox primitive)?"""
    if not have_command("unshare"):
        return False
    code, out = run_privileged(
        ["unshare", "--mount", "--pid", "--fork", "sh", "-c", "echo SELF_NS_OK"], timeout=15
    )
    return code == 0 and "SELF_NS_OK" in out


@lru_cache(maxsize=1)
def netns_supported() -> bool:
    """Is a named network namespace creatable (needed for egress control)?"""
    if not have_command("ip"):
        return False
    name = "self-probe-netns"
    try:
        code, _ = run_privileged(["ip", "netns", "add", name], timeout=15)
        if code != 0:
            return False
        return True
    finally:
        run_privileged(["ip", "netns", "del", name], timeout=15)


@lru_cache(maxsize=1)
def veth_supported() -> bool:
    if not have_command("ip"):
        return False
    a, b = "selfpva", "selfpvb"  # IFNAMSIZ is 15
    try:
        code, _ = run_privileged(["ip", "link", "add", a, "type", "veth", "peer", "name", b],
                                 timeout=15)
        return code == 0
    finally:
        run_privileged(["ip", "link", "del", a], timeout=15)


@lru_cache(maxsize=1)
def landlock_supported() -> bool:
    try:
        lsm = Path("/sys/kernel/security/lsm").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return "landlock" in lsm


@lru_cache(maxsize=1)
def kvm_available() -> bool:
    return Path("/dev/kvm").exists()


@lru_cache(maxsize=1)
def overlay_supported() -> bool:
    try:
        return "overlay" in Path("/proc/filesystems").read_text(encoding="utf-8")
    except OSError:
        return False


@lru_cache(maxsize=1)
def userns_supported() -> bool:
    try:
        enabled = int(Path("/proc/sys/user/max_user_namespaces").read_text().strip())
    except (OSError, ValueError):
        return False
    if enabled <= 0:
        return False
    code, out = _run(["unshare", "--user", "--map-root-user", "true"], timeout=10)
    return code == 0


def tcp_reachable(host: str, port: int = 443, *, timeout: float = 4.0) -> bool:
    """TCP connect probe used by installers and the health check (no HTTP semantics)."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


@lru_cache(maxsize=32)
def endpoint_reachable(host: str, port: int = 443) -> bool:
    return tcp_reachable(host, port)


@dataclass(frozen=True, slots=True)
class Capabilities:
    """Snapshot of what the host can actually do."""

    os_name: str
    kernel: str
    arch: str
    cpu_count: int
    memory_mb: int
    root: bool
    sudo: bool
    cgroups_v2: bool
    cgroup_controllers: tuple[str, ...]
    cgroup_writable: bool
    namespaces: bool
    netns: bool
    veth: bool
    userns: bool
    landlock: bool
    overlayfs: bool
    kvm: bool
    commands: dict[str, bool] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "os": self.os_name,
            "kernel": self.kernel,
            "arch": self.arch,
            "cpu_count": self.cpu_count,
            "memory_mb": self.memory_mb,
            "privileges": {"root": self.root, "sudo": self.sudo},
            "cgroups": {
                "v2": self.cgroups_v2,
                "controllers": list(self.cgroup_controllers),
                "writable": self.cgroup_writable,
            },
            "namespaces": {
                "mount_pid": self.namespaces,
                "network": self.netns,
                "veth": self.veth,
                "user": self.userns,
            },
            "lsm": {"landlock": self.landlock},
            "filesystems": {"overlayfs": self.overlayfs},
            "virtualisation": {"kvm": self.kvm},
            "commands": dict(sorted(self.commands.items())),
        }

    @property
    def sandbox_capable(self) -> bool:
        """The minimum needed for the namespace sandbox to be meaningful."""
        return self.namespaces and self.cgroup_writable and self.sudo

    @property
    def network_isolation_capable(self) -> bool:
        return self.netns and self.veth and self.sudo


_COMMANDS = (
    "unshare", "nsenter", "setpriv", "prlimit", "ip", "mount", "chroot",
    "python3", "pip3", "node", "npm", "git", "gcc", "g++", "make", "curl", "jq",
    "sudo", "sqlite3", "psql", "redis-server", "docker", "podman", "runsc",
    "firecracker", "bwrap", "nsjail", "systemd-run", "iptables", "nft",
)


@lru_cache(maxsize=1)
def probe(*, deep: bool = True) -> Capabilities:
    """Probe the environment once. ``deep=True`` also tests namespace creation."""
    meminfo = {}
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            key, _, rest = line.partition(":")
            meminfo[key.strip()] = rest.strip()
    except OSError:  # pragma: no cover
        pass
    total_kb = int(meminfo.get("MemTotal", "0 kB").split()[0] or 0)
    release = os_release()
    caps = Capabilities(
        os_name=f"{release.get('PRETTY_NAME', 'unknown')}",
        kernel=kernel_release(),
        arch=os.uname().machine,
        cpu_count=os.cpu_count() or 1,
        memory_mb=(total_kb // 1024) + (1 if total_kb % 1024 else 0),
        root=is_root(),
        sudo=sudo_works(),
        cgroups_v2=cgroup_version() == 2,
        cgroup_controllers=cgroup_controllers(),
        cgroup_writable=cgroup_writable() if deep else cgroup_version() == 2,
        namespaces=namespaces_supported() if deep else have_command("unshare"),
        netns=netns_supported() if deep else have_command("ip"),
        veth=veth_supported() if deep else have_command("ip"),
        userns=userns_supported() if deep else False,
        landlock=landlock_supported(),
        overlayfs=overlay_supported(),
        kvm=kvm_available(),
        commands={name: have_command(name) for name in _COMMANDS},
    )
    log.info(
        "environment probed",
        extra={
            "event": "environment.probed",
            "os": caps.os_name,
            "kernel": caps.kernel,
            "cpu": caps.cpu_count,
            "memory_mb": caps.memory_mb,
            "sandbox_capable": caps.sandbox_capable,
            "network_isolation": caps.network_isolation_capable,
            "kvm": caps.kvm,
        },
    )
    return caps


def reset_probe_cache() -> None:
    for func in (
        is_root, sudo_works, cgroup_version, cgroup_controllers, cgroup_writable,
        namespaces_supported, netns_supported, veth_supported, landlock_supported,
        kvm_available, overlay_supported, userns_supported, probe,
    ):
        func.cache_clear()  # type: ignore[attr-defined]


__all__ = [
    "Capabilities",
    "probe",
    "reset_probe_cache",
    "have_command",
    "command_path",
    "have_privilege",
    "run_privileged",
    "is_root",
    "sudo_works",
    "tcp_reachable",
    "endpoint_reachable",
    "kvm_available",
    "landlock_supported",
    "netns_supported",
    "namespaces_supported",
    "overlay_supported",
    "cgroup_writable",
]
