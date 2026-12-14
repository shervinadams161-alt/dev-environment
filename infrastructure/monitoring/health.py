"""Health checks: what SELF can actually prove about itself right now.

A health endpoint that only answers "200 OK while the process is alive" is worse than none, because
it reports green during exactly the failures that matter.  Each check below verifies a *capability*
rather than a heartbeat, and returns a structured result so the API can show which subsystem degraded.

Checks are cheap and side-effect free apart from one deliberate exception: the network check opens a
TCP connection to the local egress gateway (never to the internet), because the most common failure in
this environment is a gateway that is running but unreachable from the workspace namespace.
"""

from __future__ import annotations

import os
import shutil
import socket
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable

from ..core.logging import get_logger

log = get_logger("monitoring.health")


class Health(str, Enum):
    OK = "ok"
    DEGRADED = "degraded"
    FAILING = "failing"


@dataclass(slots=True)
class CheckResult:
    name: str
    status: Health
    detail: str = ""
    latency_ms: float = 0.0
    data: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status.value,
            "detail": self.detail,
            "latency_ms": round(self.latency_ms, 2),
            "data": self.data,
        }


@dataclass(slots=True)
class HealthReport:
    status: Health
    checks: list[CheckResult]
    version: str = "1"
    checked_at: float = field(default_factory=time.time)

    def as_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "checked_at": self.checked_at,
            "version": self.version,
            "checks": [check.as_dict() for check in self.checks],
        }

    def http_status(self) -> int:
        """503 when anything is *failing*; 200 otherwise (degraded still serves traffic)."""
        return 503 if self.status is Health.FAILING else 200


# ---------------------------------------------------------------------------
# Individual checks
# ---------------------------------------------------------------------------


def check_database(database: Any) -> CheckResult:
    started = time.perf_counter()
    try:
        row = database.query_one("SELECT COUNT(*) AS n FROM workspaces")
        count = int(row["n"]) if row else 0
        return CheckResult(
            "database",
            Health.OK,
            f"{count} workspace(s)",
            (time.perf_counter() - started) * 1000,
            {"workspaces": count, "path": str(getattr(database, "path", ""))},
        )
    except Exception as exc:
        return CheckResult(
            "database", Health.FAILING, f"{type(exc).__name__}: {exc}",
            (time.perf_counter() - started) * 1000,
        )


def check_disk(paths: list[Path], *, min_free_mb: int = 512) -> CheckResult:
    started = time.perf_counter()
    worst: tuple[Path, int] | None = None
    total_free = 0
    for path in paths:
        probe = path
        while not probe.exists() and probe.parent != probe:
            probe = probe.parent
        try:
            usage = shutil.disk_usage(probe)
        except OSError:
            continue
        free_mb = usage.free // (1024 * 1024)
        total_free += free_mb
        if worst is None or free_mb < worst[1]:
            worst = (path, free_mb)
    if worst is None:
        return CheckResult("disk", Health.FAILING, "no probe path is readable")
    status = Health.OK if worst[1] >= min_free_mb else Health.DEGRADED
    if worst[1] < min_free_mb // 4:
        status = Health.FAILING
    return CheckResult(
        "disk", status, f"min free {worst[1]} MiB at {worst[0]}",
        (time.perf_counter() - started) * 1000,
        {"free_mb": worst[1], "probed": str(worst[0])},
    )


def check_cgroups(root: Path) -> CheckResult:
    """Verify cgroup v2 is present *and* SELF can actually create cgroups under it.

    The unified root is normally read-only for non-root users; SELF creates ``self-<workspace>``
    subtrees through ``sudo -n``.  Treating "not writable by this uid" as a failure would report a
    healthy system as broken, so the check mirrors the real creation path: delegate ownership when
    possible, otherwise require an existing SELF subtree or privilege escalation to work.
    """
    from ..core.environment import have_privilege

    started = time.perf_counter()
    if not root.is_dir():
        return CheckResult(
            "cgroups", Health.FAILING, f"cgroup2 root not present: {root}",
            (time.perf_counter() - started) * 1000,
        )
    controllers_file = root / "cgroup.controllers"
    controllers = (
        controllers_file.read_text().split() if controllers_file.is_file() else []
    )
    existing = sorted(p.name for p in root.glob("self-*") if p.is_dir())
    writable = os.access(root, os.W_OK)
    privileged = have_privilege()

    status = Health.OK
    detail = f"controllers={','.join(controllers) or 'none'}"
    if not controllers:
        status = Health.FAILING
        detail = "no cgroup v2 controllers exposed"
    elif not writable and not privileged and not existing:
        status = Health.FAILING
        detail += "; cannot create cgroups (not writable, no sudo)"
    elif not writable and not privileged:
        status = Health.DEGRADED
        detail += "; existing cgroups usable but no privilege to create new ones"

    return CheckResult(
        "cgroups", status, detail,
        (time.perf_counter() - started) * 1000,
        {
            "controllers": controllers,
            "root_writable": writable,
            "sudo": privileged,
            "self_cgroups": existing,
        },
    )


def check_gateway(host: str, port: int, *, timeout: float = 1.0) -> CheckResult:
    """Prove the egress gateway accepts connections. Never touches the internet."""
    started = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            pass
    except OSError as exc:
        return CheckResult(
            "egress_gateway", Health.FAILING, f"{host}:{port} unreachable: {exc}",
            (time.perf_counter() - started) * 1000, {"host": host, "port": port},
        )
    return CheckResult(
        "egress_gateway", Health.OK, f"listening on {host}:{port}",
        (time.perf_counter() - started) * 1000, {"host": host, "port": port},
    )


def check_browser(controller: Any) -> CheckResult:
    started = time.perf_counter()
    try:
        status = controller.status()
    except Exception as exc:
        return CheckResult("browser", Health.DEGRADED, f"{type(exc).__name__}: {exc}")
    if not status.get("provisioned"):
        return CheckResult(
            "browser", Health.DEGRADED, f"not provisioned: {status.get('reason')}",
            (time.perf_counter() - started) * 1000, status,
        )
    return CheckResult(
        "browser", Health.OK, "provisioned", (time.perf_counter() - started) * 1000, status
    )


def check_profiles(profiles_dir: Path) -> CheckResult:
    started = time.perf_counter()
    if not profiles_dir.is_dir():
        return CheckResult("profiles", Health.DEGRADED, f"missing: {profiles_dir}")
    manifests = sorted(profiles_dir.glob("*/profile.toml"))
    if not manifests:
        return CheckResult("profiles", Health.FAILING, "no profile.toml found")
    return CheckResult(
        "profiles", Health.OK, f"{len(manifests)} profile(s)",
        (time.perf_counter() - started) * 1000,
        {"count": len(manifests), "names": [p.parent.name for p in manifests]},
    )


Check = Callable[[], CheckResult]


def run_checks(checks: list[Check]) -> HealthReport:
    """Run every check; never raise. Overall status is the worst individual status."""
    results: list[CheckResult] = []
    for check in checks:
        try:
            results.append(check())
        except Exception as exc:  # pragma: no cover - a broken check is itself a finding
            results.append(
                CheckResult(getattr(check, "__name__", "check"), Health.FAILING,
                            f"check raised {type(exc).__name__}: {exc}")
            )
    rank = {Health.OK: 0, Health.DEGRADED: 1, Health.FAILING: 2}
    worst = max((result.status for result in results), key=lambda item: rank[item], default=Health.OK)
    return HealthReport(status=worst, checks=results)


__all__ = [
    "Check",
    "CheckResult",
    "Health",
    "HealthReport",
    "check_browser",
    "check_cgroups",
    "check_database",
    "check_disk",
    "check_gateway",
    "check_profiles",
    "run_checks",
]
