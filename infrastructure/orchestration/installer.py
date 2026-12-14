"""Toolchain installation.

Installation happens **inside** the workspace sandbox, so a package install is subject to the same
resource limits, egress policy and audit trail as any other command.  This module only *decides what to
run*; execution belongs to the workspace manager.

Rules that keep the reports honest:

* ``pip`` / ``npm`` installs are allowed and are pinned when the profile pins a version.
* ``apt`` is refused with the reason from the network audit (no mirror reachable).
* ``github-release`` is refused unless the binary is already present — we do not pretend to fetch what
  we cannot reach.
* ``unsupported`` is refused with the declared note.
"""

from __future__ import annotations

from typing import Any

from ..core.errors import UnavailableError, ValidationError
from ..core.logging import get_logger
from .profiles import Profile, Toolchain

log = get_logger("orchestration.installer")

#: Where pip installs land inside the sandbox.  ``--user`` keeps the system tree untouched
#: (it is read-only anyway) and puts packages in the workspace-private overlay.
# `--break-system-packages` is required because the rootfs toolchain reuses the distro python,
# which is PEP 668 "externally managed" (pip >= 23 refuses plain installs in it; verified exit 1
# without the flag).  The install target is always the workspace's private rootfs overlay, never
# the host.
PIP_FLAGS = ("--user", "--no-input", "--disable-pip-version-check", "--break-system-packages")
NPM_FLAGS = ("--no-audit", "--no-fund", "--no-update-notifier")


def build_install_command(toolchain: Toolchain) -> list[str]:
    """Return the argv that installs ``toolchain`` inside a sandbox."""
    source = toolchain.source
    if source == "pip":
        if not toolchain.packages:
            raise ValidationError("pip toolchain has no packages", toolchain=toolchain.name)
        return ["python3", "-m", "pip", "install", *PIP_FLAGS, *toolchain.packages]
    if source == "npm":
        if not toolchain.packages:
            raise ValidationError("npm toolchain has no packages", toolchain=toolchain.name)
        return ["npm", "install", "--global", *NPM_FLAGS, *toolchain.packages]
    if source == "system":
        if toolchain.binary:
            return ["sh", "-c", toolchain.verify or f"command -v {toolchain.binary}"]
        raise UnavailableError("system toolchain has no binary to verify", toolchain=toolchain.name)
    if source == "apt":
        raise UnavailableError(
            "cannot install from apt in this environment: the Debian mirror is unreachable",
            toolchain=toolchain.name,
            evidence="reports/environment-audit.md DL-1",
        )
    if source == "github-release":
        raise UnavailableError(
            "cannot fetch a GitHub release binary in this environment",
            toolchain=toolchain.name,
            evidence="reports/network-audit.md §3 (release/CDN hosts blocked)",
        )
    if source == "script":
        raise UnavailableError(
            "script-sourced toolchains must be installed explicitly by an operator",
            toolchain=toolchain.name,
        )
    raise ValidationError(f"unknown toolchain source {source!r}", toolchain=toolchain.name)


def plan_installation(profile: Profile, *, only: list[str] | None = None) -> dict[str, Any]:
    """Describe what installing a profile would do, without doing it."""
    steps: list[dict[str, Any]] = []
    for toolchain in profile.toolchains:
        if only and toolchain.name not in only:
            continue
        available, reason = toolchain.availability()
        entry: dict[str, Any] = {
            "toolchain": toolchain.name,
            "source": toolchain.source,
            "available": available,
            "reason": reason,
            "optional": toolchain.optional,
        }
        if available and toolchain.source in {"pip", "npm"}:
            entry["command"] = build_install_command(toolchain)
            entry["action"] = "install"
        elif available:
            entry["action"] = "verify"
            entry["command"] = ["sh", "-c", toolchain.verify or "true"]
        else:
            entry["action"] = "skip"
        steps.append(entry)

    required_failures = [s for s in steps if not s["available"] and not s["optional"]]
    return {
        "profile": profile.name,
        "steps": steps,
        "installable": len(required_failures) == 0,
        "blocking": [s["toolchain"] for s in required_failures],
    }


def install_profile(
    manager: Any, workspace_id: str, profile_name: str, *, only: list[str] | None = None,
) -> dict[str, Any]:
    """Install every installable toolchain of a profile into a workspace."""
    profile = manager.profiles.load(profile_name)
    results: list[dict[str, Any]] = []
    for toolchain in profile.toolchains:
        if only and toolchain.name not in only:
            continue
        available, reason = toolchain.availability()
        if not available:
            results.append(
                {"toolchain": toolchain.name, "status": "unavailable", "reason": reason}
            )
            continue
        if toolchain.source in {"system", "script"}:
            results.append({"toolchain": toolchain.name, "status": "present", "reason": reason})
            continue
        try:
            argv = build_install_command(toolchain)
        except UnavailableError as exc:
            results.append({"toolchain": toolchain.name, "status": "unavailable",
                            "reason": str(exc)})
            continue
        log.info(
            "installing toolchain",
            extra={"event": "toolchain.install", "workspace": workspace_id,
                   "toolchain": toolchain.name, "source": toolchain.source},
        )
        result = manager.execute(workspace_id, argv, timeout_s=900)
        results.append(
            {
                "toolchain": toolchain.name,
                "status": "installed" if result.ok else "failed",
                "exit_code": result.exit_code,
                "exec_id": result.exec_id,
                "stderr_tail": result.stderr[-400:] if not result.ok else "",
            }
        )
    return {"profile": profile.name, "workspace": workspace_id, "results": results}


__all__ = ["build_install_command", "plan_installation", "install_profile", "PIP_FLAGS", "NPM_FLAGS"]
