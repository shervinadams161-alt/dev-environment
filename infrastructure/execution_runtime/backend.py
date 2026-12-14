"""Runtime abstraction.

Every isolation mechanism is a `Runtime`.  Callers (workspace manager, API, browser driver) never know
which one is active.  This is the swap point for Firecracker/gVisor described in the architecture
document: a new backend implements four methods and registers itself.

Backends available here:

``namespace``   mount/PID/UTS/IPC/net namespaces + chroot + uid drop + Landlock + cgroups.
                Implemented and tested in this environment.
``local``       no isolation.  Refused unless ``runtime.allow_unsafe_local = true``.
``gvisor``      adapter stub: reports unavailable (``runsc`` not installed and not installable here).
``microvm``     adapter stub for E2B/Firecracker: reports unavailable (no ``/dev/kvm``).
"""

from __future__ import annotations

import shutil
from dataclasses import dataclass, field
from typing import Any, Mapping, Protocol, Sequence, runtime_checkable

from ..core.config import Settings
from ..core.environment import probe
from ..core.errors import ConfigError, UnavailableError
from ..core.logging import get_logger

log = get_logger("execution.backend")


@dataclass(frozen=True, slots=True)
class ExecSpec:
    """A request to run one command inside a workspace."""

    argv: Sequence[str]
    cwd: str = "/workspace"
    env: Mapping[str, str] = field(default_factory=dict)
    timeout_s: float = 120.0
    stdin: bytes | None = None
    max_output_bytes: int = 1_048_576
    #: Effective cgroup limits for this execution (already resolved from config + workspace overrides).
    memory_mb: int = 768
    pids_max: int = 256
    cpu_quota: float = 1.0
    #: Extra read/write paths for Landlock, in addition to the built-in set.
    extra_rw_paths: Sequence[str] = field(default_factory=tuple)


@dataclass(frozen=True, slots=True)
class ExecResult:
    """Outcome of one execution."""

    exec_id: str
    argv: tuple[str, ...]
    exit_code: int | None
    signal: int | None
    timed_out: bool
    oom_killed: bool
    stdout: str
    stderr: str
    stdout_truncated: bool
    stderr_truncated: bool
    duration_ms: float
    started_at: str
    backend: str
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.timed_out and self.error is None

    def as_dict(self) -> dict[str, Any]:
        return {
            "exec_id": self.exec_id,
            "argv": list(self.argv),
            "exit_code": self.exit_code,
            "signal": self.signal,
            "timed_out": self.timed_out,
            "oom_killed": self.oom_killed,
            "duration_ms": self.duration_ms,
            "started_at": self.started_at,
            "backend": self.backend,
            "stdout_bytes": len(self.stdout),
            "stderr_bytes": len(self.stderr),
            "stdout_truncated": self.stdout_truncated,
            "stderr_truncated": self.stderr_truncated,
            "ok": self.ok,
            "error": self.error,
        }


@dataclass(frozen=True, slots=True)
class Capabilities:
    """What a backend can actually do, reported to the API and the health check."""

    name: str
    available: bool
    reason: str | None
    filesystem_isolation: bool
    pid_isolation: bool
    network_isolation: bool
    resource_limits: bool
    privilege_drop: bool
    landlock: bool
    seccomp: bool
    notes: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "available": self.available,
            "reason": self.reason,
            "filesystem_isolation": self.filesystem_isolation,
            "pid_isolation": self.pid_isolation,
            "network_isolation": self.network_isolation,
            "resource_limits": self.resource_limits,
            "privilege_drop": self.privilege_drop,
            "landlock": self.landlock,
            "seccomp": self.seccomp,
            "notes": list(self.notes),
        }


@runtime_checkable
class Runtime(Protocol):
    """Isolation backend contract."""

    name: str

    def capabilities(self) -> Capabilities: ...

    def build_entry_script(self, workspace: Any, spec: ExecSpec, *, netns: str | None) -> list[str]:
        """Produce the argv used to launch a sandboxed command."""
        ...

    def execute(self, workspace: Any, spec: ExecSpec, *, netns: str | None = None) -> ExecResult: ...

    def teardown(self, workspace: Any) -> None: ...


# ---------------------------------------------------------------------------------------------
# Backend registry
# ---------------------------------------------------------------------------------------------

_REGISTRY: dict[str, type[Runtime]] = {}


def register(name: str):
    def decorator(cls: type[Runtime]) -> type[Runtime]:
        cls.name = name  # type: ignore[attr-defined]
        _REGISTRY[name] = cls
        return cls

    return decorator


def registered() -> dict[str, type[Runtime]]:
    _ensure_builtin_backends()
    return dict(_REGISTRY)


def _ensure_builtin_backends() -> None:
    # Imported for their registration side effect.
    from . import namespace_backend  # noqa: F401
    from . import local_backend  # noqa: F401
    from . import adapter_backends  # noqa: F401


def select(settings: Settings) -> Runtime:
    """Choose a backend according to configuration and real capabilities."""
    _ensure_builtin_backends()
    requested = settings.runtime.backend

    if requested == "local":
        if not settings.runtime.allow_unsafe_local:
            raise ConfigError(
                "runtime.backend=local disables isolation and requires runtime.allow_unsafe_local=true"
            )
        runtime = _REGISTRY["local"]()
        log.warning(
            "unsafe local backend selected",
            extra={"event": "backend.local_unsafe", "backend": "local"},
        )
        return runtime

    if requested in _REGISTRY and requested != "auto":
        runtime = _REGISTRY[requested]()
        caps = runtime.capabilities()
        if not caps.available:
            raise UnavailableError(
                f"requested runtime backend {requested!r} is unavailable",
                reason=caps.reason,
                requested=requested,
            )
        return runtime

    # auto: prefer the strongest available isolation.
    order = ("microvm", "gvisor", "namespace")
    reasons: dict[str, str | None] = {}
    for name in order:
        cls = _REGISTRY.get(name)
        if cls is None:
            continue
        runtime = cls()
        caps = runtime.capabilities()
        reasons[name] = caps.reason
        if caps.available:
            log.info(
                "runtime backend selected",
                extra={"event": "backend.selected", "backend": name, "requested": requested},
            )
            return runtime

    if settings.runtime.allow_unsafe_local:
        log.warning(
            "falling back to unsafe local backend",
            extra={"event": "backend.local_fallback", "probed": reasons},
        )
        return _REGISTRY["local"]()

    raise UnavailableError(
        "no isolation backend is available; refusing to run untrusted code unsandboxed",
        probed=reasons,
        hint="set SELF_ALLOW_UNSAFE_LOCAL=1 only for throwaway local development",
    )


def describe_backends() -> list[dict[str, Any]]:
    """Capability report for all registered backends (used by `self doctor` and the API)."""
    _ensure_builtin_backends()
    out = []
    for name, cls in sorted(_REGISTRY.items()):
        try:
            out.append(cls().capabilities().as_dict())
        except Exception as exc:  # pragma: no cover - defensive
            out.append({"name": name, "available": False, "reason": f"probe failed: {exc}"})
    return out


__all__ = [
    "Runtime",
    "ExecSpec",
    "ExecResult",
    "Capabilities",
    "select",
    "register",
    "registered",
    "describe_backends",
]
