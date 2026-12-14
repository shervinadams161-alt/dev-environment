"""Local backend — no isolation.

Explicitly opt-in (``runtime.backend = "local"`` + ``runtime.allow_unsafe_local = true``).  It exists
only so that tests and CI can exercise the control plane on a machine without namespaces, and so the
API can be demonstrated.  Every execution through this backend is logged at WARNING with
``event = "backend.local_execution"``.

It never touches cgroups (a "limit" that is not enforced would be a lie) and it refuses to run commands
containing obvious privilege-boundary violations, so that a misconfiguration fails loudly rather than
quietly running root-level commands.
"""

from __future__ import annotations

import os
import subprocess
import time
from datetime import datetime, timezone
from typing import Any

from ..core.ids import PREFIX_EXEC, new_id
from ..core.logging import get_logger
from ..core.redact import default_redactor
from .backend import Capabilities, ExecResult, ExecSpec, register
from .env import build_sandbox_env

log = get_logger("execution.local")

REFUSED_PREFIXES = ("sudo", "su", "mount", "umount", "insmod", "modprobe")


@register("local")
class LocalBackend:
    name = "local"

    def capabilities(self) -> Capabilities:
        return Capabilities(
            name=self.name,
            available=True,
            reason=None,
            filesystem_isolation=False,
            pid_isolation=False,
            network_isolation=False,
            resource_limits=False,
            privilege_drop=False,
            landlock=False,
            seccomp=False,
            notes=(
                "UNSAFE: no isolation. Only for tests and demonstrations.",
                "resource limits are NOT enforced by this backend",
            ),
        )

    def build_entry_script(self, workspace: Any, spec: ExecSpec, *, netns: str | None = None) -> list[str]:
        return list(spec.argv)

    def execute(self, workspace: Any, spec: ExecSpec, *, netns: str | None = None) -> ExecResult:
        exec_id = new_id(PREFIX_EXEC)
        started_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        started = time.monotonic()
        if not spec.argv:
            return ExecResult(
                exec_id=exec_id, argv=(), exit_code=None, signal=None, timed_out=False,
                oom_killed=False, stdout="", stderr="", stdout_truncated=False,
                stderr_truncated=False, duration_ms=0.0, started_at=started_at,
                backend=self.name, error="empty command",
            )
        if spec.argv[0] in REFUSED_PREFIXES:
            return ExecResult(
                exec_id=exec_id, argv=tuple(spec.argv), exit_code=None, signal=None,
                timed_out=False, oom_killed=False, stdout="", stderr="",
                stdout_truncated=False, stderr_truncated=False, duration_ms=0.0,
                started_at=started_at, backend=self.name,
                error=f"refused by local backend: {spec.argv[0]!r}",
            )

        env = build_sandbox_env(
            workspace_id=getattr(workspace, "id", "ws-unknown"),
            extra=dict(spec.env),
            proxy_url=None,
        )
        cwd = getattr(workspace, "project_dir", None)
        log.warning(
            "executing without isolation",
            extra={"event": "backend.local_execution", "workspace": getattr(workspace, "id", None),
                   "exec_id": exec_id},
        )
        timed_out = False
        try:
            proc = subprocess.run(
                list(spec.argv),
                cwd=str(cwd) if cwd and os.path.isdir(str(cwd)) else None,
                env=env,
                input=spec.stdin,
                capture_output=True,
                timeout=spec.timeout_s,
                check=False,
            )
            out = proc.stdout[: spec.max_output_bytes]
            err = proc.stderr[: spec.max_output_bytes]
            code: int | None = proc.returncode
            sig = None
            if code is not None and code < 0:
                sig, code = -code, None
            truncated_out = len(proc.stdout) > spec.max_output_bytes
            truncated_err = len(proc.stderr) > spec.max_output_bytes
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            out = (exc.stdout or b"")[: spec.max_output_bytes]
            err = (exc.stderr or b"")[: spec.max_output_bytes]
            code, sig = None, 9
            truncated_out = truncated_err = False

        redactor = default_redactor()
        return ExecResult(
            exec_id=exec_id,
            argv=tuple(redactor.argv(spec.argv)),
            exit_code=code,
            signal=sig,
            timed_out=timed_out,
            oom_killed=False,
            stdout=redactor.text(out.decode("utf-8", "replace")),
            stderr=redactor.text(err.decode("utf-8", "replace")),
            stdout_truncated=truncated_out,
            stderr_truncated=truncated_err,
            duration_ms=round((time.monotonic() - started) * 1000, 2),
            started_at=started_at,
            backend=self.name,
        )

    def teardown(self, workspace: Any) -> None:
        return None


__all__ = ["LocalBackend"]
