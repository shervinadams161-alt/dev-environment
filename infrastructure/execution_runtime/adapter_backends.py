"""Adapter backends for stronger isolation that is not available in this environment.

Both classes are *honest*: `capabilities()` probes reality and reports ``available=False`` with the exact
missing prerequisite.  They implement the same `Runtime` contract, so promoting them is a matter of
supplying the binary (and, for Firecracker, a host with nested virtualisation) — no caller changes.

See docs/architecture.md §Runtime backends and reports/implementation-roadmap.md (deferred items).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..core.environment import have_command, kvm_available
from ..core.errors import UnavailableError
from .backend import Capabilities, ExecResult, ExecSpec, register


@register("gvisor")
class GvisorBackend:
    """OCI sandbox driven by ``runsc``.

    Requires ``runsc`` + ``containerd`` (or ``podman`` with the runsc runtime).  Neither is installable
    here: ``apt`` is blocked and no distribution channel for the binary is reachable
    (reports/environment-audit.md DL-1, reports/implementation-roadmap.md deferred items).
    """

    name = "gvisor"

    def capabilities(self) -> Capabilities:
        runsc = have_command("runsc")
        containerd = have_command("containerd") or have_command("podman")
        problems = []
        if not runsc:
            problems.append("runsc binary not installed (apt/registry unreachable in this environment)")
        if not containerd:
            problems.append("no OCI runtime manager (containerd/podman) available")
        return Capabilities(
            name=self.name,
            available=runsc and containerd,
            reason="; ".join(problems) if problems else None,
            filesystem_isolation=True,
            pid_isolation=True,
            network_isolation=True,
            resource_limits=True,
            privilege_drop=True,
            landlock=False,
            seccomp=True,
            notes=("syscall-level isolation via the gVisor user-space kernel",),
        )

    def build_entry_script(self, workspace: Any, spec: ExecSpec, *, netns: str | None = None) -> list[str]:
        raise UnavailableError("gVisor backend is not available", reason=self.capabilities().reason)

    def execute(self, workspace: Any, spec: ExecSpec, *, netns: str | None = None) -> ExecResult:
        raise UnavailableError("gVisor backend is not available", reason=self.capabilities().reason)

    def teardown(self, workspace: Any) -> None:
        return None


@register("microvm")
class MicroVMBackend:
    """Firecracker microVM backend (the production target per the SELF research).

    Requires ``/dev/kvm``.  This sandbox is itself a KVM guest without nested virtualisation
    (reports/hardware-inventory.md DL-2), so the backend reports unavailable rather than pretending.
    On a suitable host, ``E2B``/``jailer`` would be driven from here and the rest of the stack would be
    unchanged.
    """

    name = "microvm"

    def capabilities(self) -> Capabilities:
        problems = []
        if not kvm_available():
            problems.append("/dev/kvm is absent: nested virtualisation is not exposed to this sandbox")
        if not (have_command("firecracker") or have_command("jailer")):
            problems.append("firecracker/jailer binaries are not installed")
        return Capabilities(
            name=self.name,
            available=not problems,
            reason="; ".join(problems) if problems else None,
            filesystem_isolation=True,
            pid_isolation=True,
            network_isolation=True,
            resource_limits=True,
            privilege_drop=True,
            landlock=False,
            seccomp=True,
            notes=(
                "hardware-virtualised boundary (Firecracker/E2B): the strongest isolation available",
                "hot path: boot < 200 ms, < 5 MiB overhead per microVM",
            ),
        )

    def build_entry_script(self, workspace: Any, spec: ExecSpec, *, netns: str | None = None) -> list[str]:
        raise UnavailableError("microVM backend is not available", reason=self.capabilities().reason)

    def execute(self, workspace: Any, spec: ExecSpec, *, netns: str | None = None) -> ExecResult:
        raise UnavailableError("microVM backend is not available", reason=self.capabilities().reason)

    def teardown(self, workspace: Any) -> None:
        return None


__all__ = ["GvisorBackend", "MicroVMBackend"]
