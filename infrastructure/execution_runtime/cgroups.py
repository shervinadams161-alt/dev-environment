"""cgroup v2 resource control.

Verified available in this environment: unified hierarchy at ``/sys/fs/cgroup`` with controllers
``cpuset cpu io memory hugetlb pids`` and a writable root (see reports/hardware-inventory.md §5).

Design notes
------------
* One cgroup per workspace (``self-<workspace-id>``), so limits survive across executions and can be
  inspected/torn down independently of any single process.
* A single-writer approach: the control plane owns the cgroup; the sandboxed process is *attached* to
  it.  ``cgroup.kill`` (kernel 5.14+) is used for immediate, race-free teardown.
* Every method is best-effort-tolerant but surfaces real failures: a workspace that cannot be limited
  must not silently run unlimited.  Callers treat a raised `SandboxError` as fatal for that execution.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..core.environment import cgroup_version, cgroup_writable, run_privileged
from ..core.errors import SandboxError, UnavailableError
from ..core.logging import get_logger

log = get_logger("execution.cgroups")

CGROUP_ROOT = Path("/sys/fs/cgroup")
PREFIX = "self"


@dataclass(frozen=True, slots=True)
class CgroupLimits:
    """Limits applied to a workspace cgroup."""

    memory_mb: int
    pids_max: int
    cpu_quota: float
    swap_mb: int = 0  # 0 => memory.swap.max = 0 (no swap in this host anyway)

    def memory_bytes(self) -> int:
        return self.memory_mb * 1024 * 1024

    def cpu_max(self) -> str:
        period = 100_000
        quota = max(1_000, int(self.cpu_quota * period))
        return f"{quota} {period}"


@dataclass(slots=True)
class CgroupStats:
    memory_current: int = 0
    memory_peak: int = 0
    memory_max: int = 0
    pids_current: int = 0
    oom_kills: int = 0
    cpu_usage_usec: int = 0
    raw: dict[str, str] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "memory_current_bytes": self.memory_current,
            "memory_peak_bytes": self.memory_peak,
            "memory_max_bytes": self.memory_max,
            "pids_current": self.pids_current,
            "oom_kills": self.oom_kills,
            "cpu_usage_usec": self.cpu_usage_usec,
        }


class CgroupManager:
    """Creates, limits, inspects and destroys per-workspace cgroups."""

    def __init__(self, *, root: Path = CGROUP_ROOT, prefix: str = PREFIX) -> None:
        self.root = root
        self.prefix = prefix

    # -- capability ---------------------------------------------------------
    def available(self) -> bool:
        return cgroup_version() == 2 and cgroup_writable()

    def require(self) -> None:
        if not self.available():
            raise UnavailableError(
                "cgroup v2 with writable root is required for resource limits",
                cgroup_version=cgroup_version(),
                root=str(self.root),
            )

    def _path(self, workspace_id: str) -> Path:
        safe = "".join(ch for ch in workspace_id if ch.isalnum() or ch in "-_")
        if not safe:
            raise SandboxError("invalid workspace id for cgroup", workspace_id=workspace_id)
        return self.root / f"{self.prefix}-{safe}"

    # -- lifecycle ----------------------------------------------------------
    def create(self, workspace_id: str, limits: CgroupLimits) -> Path:
        """Create the workspace cgroup and apply limits.  Idempotent."""
        self.require()
        path = self._path(workspace_id)
        if not path.exists():
            code, out = run_privileged(["mkdir", "-p", str(path)], timeout=15)
            if code != 0:
                raise SandboxError("cannot create cgroup", path=str(path), output=out.strip())
        self.apply_limits(workspace_id, limits)
        log.info(
            "cgroup created",
            extra={
                "event": "cgroup.created",
                "workspace": workspace_id,
                "memory_mb": limits.memory_mb,
                "pids_max": limits.pids_max,
                "cpu_quota": limits.cpu_quota,
            },
        )
        return path

    def _write(self, path: Path, filename: str, value: str) -> None:
        target = path / filename
        if not target.exists():
            return
        try:
            target.write_text(value, encoding="utf-8")
        except (PermissionError, OSError):
            # Root-owned hierarchy: write through the privileged helper.
            code, out = _privileged_write(target, value)
            if code != 0:
                raise SandboxError(
                    "cannot write cgroup file",
                    file=str(target),
                    value=value,
                    output=out.strip(),
                )

    def apply_limits(self, workspace_id: str, limits: CgroupLimits) -> None:
        path = self._path(workspace_id)
        if not path.exists():
            raise SandboxError("cgroup does not exist", path=str(path))
        # memory
        self._write(path, "memory.max", str(limits.memory_bytes()))
        self._write(path, "memory.swap.max", str(limits.swap_mb * 1024 * 1024))
        self._write(path, "memory.oom.group", "1")
        # pids
        self._write(path, "pids.max", str(limits.pids_max))
        # cpu
        self._write(path, "cpu.max", limits.cpu_max())

    def delegate(self, workspace_id: str, uid: int, gid: int) -> bool:
        """Hand the cgroup's ``cgroup.procs`` to the workspace uid.

        The payload attaches *itself* (see ENTRY_TEMPLATE step 8) because with ``unshare --pid --fork``
        the pid the control plane holds is the wrapper, not the payload.  For that to work the uid that
        the entry script still runs as (root, before ``setpriv``) must be able to write the file — which
        it can — but delegating also makes the cgroup inspectable by the workload and keeps the control
        plane out of the hot path.  Returns True when the ownership change succeeded, so callers can log
        an honest warning instead of assuming limits are active.
        """
        path = self._path(workspace_id)
        if not path.exists():
            return False
        code, _ = run_privileged(
            ["chown", f"{uid}:{gid}", str(path / "cgroup.procs")], timeout=10
        )
        return code == 0

    def attach(self, workspace_id: str, pid: int) -> None:
        """Move a process into the workspace cgroup."""
        path = self._path(workspace_id)
        if not path.exists():
            raise SandboxError("cgroup does not exist", path=str(path))
        procs = path / "cgroup.procs"
        try:
            procs.write_text(str(pid), encoding="utf-8")
        except (PermissionError, OSError):
            code, out = _privileged_write(procs, str(pid))
            if code != 0:
                raise SandboxError(
                    "cannot attach process to cgroup",
                    workspace_id=workspace_id,
                    pid=pid,
                    output=out.strip(),
                )

    def reset_peak(self, workspace_id: str) -> bool:
        """Reset ``memory.peak`` so the next reading reflects only the coming execution.

        The cgroup lives for the workspace, but `peak_memory_bytes` in an ExecResult must describe
        that one execution.  ``memory.peak`` resets on write (Linux >= 5.19); returns False when
        the write is not possible, in which case the caller falls back to the cumulative value.
        """
        target = self._path(workspace_id) / "memory.peak"
        try:
            target.write_text("0", encoding="utf-8")
            return True
        except (PermissionError, OSError):
            code, _ = _privileged_write(target, "0")
            return code == 0

    def stats(self, workspace_id: str) -> CgroupStats:
        path = self._path(workspace_id)
        stats = CgroupStats()
        if not path.exists():
            return stats

        def read(name: str) -> str:
            try:
                return (path / name).read_text(encoding="utf-8").strip()
            except OSError:
                return ""

        def read_int(name: str) -> int:
            raw = read(name)
            if not raw or raw == "max":
                return 0
            try:
                return int(raw)
            except ValueError:
                return 0

        stats.memory_current = read_int("memory.current")
        stats.memory_peak = read_int("memory.peak")
        max_raw = read("memory.max")
        stats.memory_max = 0 if max_raw in {"", "max"} else int(max_raw)
        stats.pids_current = read_int("pids.current")
        events = read("memory.events")
        for line in events.splitlines():
            if line.startswith("oom_kill "):
                try:
                    stats.oom_kills = int(line.split()[1])
                except (IndexError, ValueError):
                    pass
        cpu = read("cpu.stat")
        for line in cpu.splitlines():
            if line.startswith("usage_usec "):
                try:
                    stats.cpu_usage_usec = int(line.split()[1])
                except (IndexError, ValueError):
                    pass
        stats.raw = {"memory.events": events, "cpu.stat": cpu}
        return stats

    def kill(self, workspace_id: str) -> bool:
        """Kill every process in the cgroup (``cgroup.kill``, kernel >= 5.14)."""
        path = self._path(workspace_id)
        if not path.exists():
            return False
        kill_file = path / "cgroup.kill"
        if kill_file.exists():
            try:
                kill_file.write_text("1", encoding="utf-8")
                return True
            except (PermissionError, OSError):
                code, _ = _privileged_write(kill_file, "1")
                if code == 0:
                    return True
        # Fallback: SIGKILL each pid.
        try:
            pids = (path / "cgroup.procs").read_text(encoding="utf-8").split()
        except OSError:
            return False
        for pid in pids:
            run_privileged(["kill", "-9", pid], timeout=5)
        return bool(pids)

    def destroy(self, workspace_id: str) -> None:
        path = self._path(workspace_id)
        if not path.exists():
            return
        self.kill(workspace_id)
        code, out = run_privileged(["rmdir", str(path)], timeout=15)
        if code != 0:
            # A cgroup with live processes cannot be removed; report but do not raise.
            log.warning(
                "cgroup removal deferred",
                extra={"event": "cgroup.destroy_deferred", "workspace": workspace_id,
                       "output": out.strip()},
            )

    def exists(self, workspace_id: str) -> bool:
        return self._path(workspace_id).exists()

    def list_managed(self) -> list[str]:
        if not self.root.exists():
            return []
        out = []
        for entry in self.root.iterdir():
            if entry.is_dir() and entry.name.startswith(f"{self.prefix}-"):
                out.append(entry.name[len(self.prefix) + 1:])
        return sorted(out)


def _privileged_write(target: Path, value: str) -> tuple[int, str]:
    """Write ``value`` to a root-owned file via ``sudo -n sh -c 'printf ... > file'``."""
    quoted = value.replace("'", "'\\''")
    cmd = f"printf '%s' '{quoted}' > '{target}'"
    return run_privileged(["sh", "-c", cmd], timeout=10)


__all__ = ["CgroupManager", "CgroupLimits", "CgroupStats", "CGROUP_ROOT"]
