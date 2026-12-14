"""Execution supervision: spawn, limit, capture, time out, audit.

Responsibilities
----------------
1. Build the sandbox argv + environment (via the backend and the env allowlist).
2. Create/refresh the workspace cgroup and attach the process.
3. Capture stdout/stderr with a hard size cap **and** a reader that cannot deadlock the child.
4. Enforce the wall-clock timeout by killing the process group *and* the cgroup.
5. Detect OOM kills from ``memory.events``.
6. Emit one structured audit record and return a fully-populated `ExecResult`.

Deliberate choices
------------------
* The payload never runs through a shell on the host side: the entry script receives the command as
  positional arguments.  A shell is only used *inside* the sandbox, where ``sh -c`` is unavoidable for
  the small fixed ``chroot`` helper.
* Output is redacted before it is returned, logged, or written to an artifact file.
* A timeout is enforced from the control plane, so a child that ignores signals still dies
  (``cgroup.kill``).
"""

from __future__ import annotations

import os
import signal
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from datetime import datetime, timezone
from typing import Any

from ..core.errors import ExecutionError, SandboxError
from ..core.ids import PREFIX_EXEC, new_id
from ..core.logging import get_logger
from ..core.redact import default_redactor
from .backend import ExecResult, ExecSpec
from .cgroups import CgroupLimits, CgroupManager
from .namespace_backend import host_script_environment, sandbox_environment

log = get_logger("execution.runner")


class _BoundedCapture(threading.Thread):
    """Reads a pipe into memory, keeping at most ``limit`` bytes and counting the rest."""

    def __init__(self, stream: Any, limit: int) -> None:
        super().__init__(daemon=True)
        self.stream = stream
        self.limit = limit
        self.buffer = bytearray()
        self.total = 0
        self.truncated = False

    def run(self) -> None:  # pragma: no cover - thread body
        try:
            while True:
                chunk = self.stream.read(65536)
                if not chunk:
                    break
                self.total += len(chunk)
                if len(self.buffer) < self.limit:
                    remaining = self.limit - len(self.buffer)
                    self.buffer.extend(chunk[:remaining])
                    if remaining < len(chunk):
                        self.truncated = True
                else:
                    self.truncated = True
        except (ValueError, OSError):
            pass
        finally:
            try:
                self.stream.close()
            except OSError:
                pass

    def text(self) -> str:
        return bytes(self.buffer).decode("utf-8", "replace")


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def run_sandboxed(
    backend: Any,
    workspace: Any,
    spec: ExecSpec,
    *,
    netns: str | None = None,
    cgroups: CgroupManager | None = None,
    extra_rw_paths: tuple[str, ...] = (),
    git_credentials: dict[str, str] | None = None,
    proxy_url: str | None = None,
) -> ExecResult:
    """Run one command inside the workspace sandbox and return its result."""
    exec_id = new_id(PREFIX_EXEC)
    redactor = default_redactor()
    cg = cgroups or getattr(backend, "cgroups", None) or CgroupManager()

    if not spec.argv:
        raise ExecutionError("empty command", exec_id=exec_id)
    if isinstance(spec.argv, str) or any(not isinstance(a, str) for a in spec.argv):
        raise ExecutionError("argv must be a sequence of strings", exec_id=exec_id)
    if spec.timeout_s <= 0:
        raise ExecutionError("timeout must be positive", exec_id=exec_id)

    # 1. cgroup with limits (a workspace without limits is not a sandbox)
    limits = CgroupLimits(
        memory_mb=spec.memory_mb, pids_max=spec.pids_max, cpu_quota=spec.cpu_quota
    )
    try:
        cg.create(workspace.id, limits)
    except Exception as exc:
        raise SandboxError(
            "cannot apply resource limits; refusing to execute", error=str(exc)
        ) from exc

    # 1b. Publish the workspace's own cgroup inside the sandbox root, read-write, so the entry script
    #     can add itself to it.  This must happen *after* create() (the directory has to exist) and
    #     *before* spawning (the mount is on the root the child is chrooted into).  Only a single
    #     kernel-created leaf directory is exposed; /sys is never mounted into the chroot, so the
    #     payload cannot read host hardware information or any sibling workspace's cgroup.  (The bind
    #     cannot be done inside the entry script: `ip netns exec` replaces /sys with a fresh sysfs, so
    #     the cgroup source path does not exist in that namespace.)
    #
    #     The bind is immediately made private.  The host mount tree is a shared peer group, and a
    #     plain `mount --bind` of a shared subtree propagates through the group and multiplies:
    #     thousands of stacked copies accumulated at both the source and the target until the mount
    #     table filled up, every mount syscall took tens of seconds (exec latency degraded 220 ms ->
    #     95 s), and later binds failed with "resource limits will NOT be enforced"
    #     (reports/security-hardening-report.md S-16).  `mount --make-private` on the new bind stops
    #     the propagation.  Verified after the fix: 20 consecutive execs leave the host mount count
    #     unchanged and each exec stays ~200 ms.
    try:
        _bind_cgroup_into_root(cg, workspace)
    except Exception as exc:
        # Fail loudly: an execution without enforced limits is not a sandboxed execution.
        raise SandboxError(
            "cannot publish cgroup into sandbox; refusing to execute without resource limits",
            error=str(exc),
        ) from exc

    # 2. environment + argv
    child_env = sandbox_environment(
        workspace, spec, proxy_url=proxy_url, git_credentials=git_credentials
    )
    script_env = host_script_environment(workspace, spec)
    # 2b. Materialise the payload environment on disk (survives `sudo`'s environment reset).
    payload_env_file = None
    preparer = getattr(workspace, "preparer", None)
    if preparer is not None and hasattr(preparer, "write_payload_env"):
        payload_env_file = preparer.write_payload_env(
            {
                **child_env,
                "SELF_UID": str(getattr(workspace, "runtime_uid", 1000)),
                "SELF_GID": str(getattr(workspace, "runtime_gid", 1000)),
                # The entry script changes into this directory before exec.
                "SELF_CWD": spec.cwd or "/workspace",
            }
        )
    elif hasattr(backend, "build_entry_script"):
        # Backends without an on-disk env file (local) are handled in their own execute().
        pass

    try:
        argv = backend.build_entry_script(
            workspace, spec, netns=netns, payload_env_file=payload_env_file
        )
    except TypeError:
        argv = backend.build_entry_script(workspace, spec, netns=netns)

    start_wall = _now_iso()
    started = time.monotonic()
    # Per-execution resource attribution: the cgroup lives for the whole workspace, so its
    # counters are cumulative.  Snapshot the OOM counter and reset memory.peak so this execution's
    # result describes this execution only (a previous OOM must not mark every later run).
    oom_before = cg.stats(workspace.id).oom_kills
    cg.reset_peak(workspace.id)
    stdout_cap = _BoundedCapture  # alias for readability
    proc: subprocess.Popen[bytes] | None = None
    out_reader: _BoundedCapture | None = None
    err_reader: _BoundedCapture | None = None
    timed_out = False
    spawn_error: str | None = None

    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE if spec.stdin is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=script_env,
            cwd=str(getattr(workspace, "cwd_host", "/")),
            start_new_session=True,  # own process group / session => killable as a unit
            close_fds=True,
        )
    except (OSError, ValueError) as exc:
        cg.destroy(workspace.id)
        raise SandboxError("failed to spawn sandboxed process", error=str(exc)) from exc

    # 3. Cgroup attachment happens inside the sandbox's entry script, not here.
    #
    #    `unshare --pid --fork` puts the entry script in a new PID namespace where it is PID 1, while
    #    `proc.pid` is the `sudo`/`unshare` wrapper.  Attaching that pid used to succeed and then exit,
    #    leaving the payload entirely outside its cgroup: a 256 MiB workspace could allocate 400 MiB
    #    because the limit applied to a process that was already gone.  The entry script now writes its
    #    own `$$` to `cgroup.procs` (see ENTRY_TEMPLATE step 8), which is the pid that survives.
    #    Verified after the fix: memory.current tracks the payload and allocation is refused.


    out_reader = _BoundedCapture(proc.stdout, spec.max_output_bytes)  # type: ignore[arg-type]
    err_reader = _BoundedCapture(proc.stderr, spec.max_output_bytes)  # type: ignore[arg-type]
    out_reader.start()
    err_reader.start()

    if spec.stdin is not None and proc.stdin is not None:
        try:
            proc.stdin.write(spec.stdin)
            proc.stdin.close()
        except (BrokenPipeError, OSError):
            pass

    try:
        proc.wait(timeout=spec.timeout_s)
    except subprocess.TimeoutExpired:
        timed_out = True
        _terminate(proc, workspace.id, cg)

    # 4. collect
    exit_code = proc.returncode
    try:
        out_reader.join(timeout=5)
        err_reader.join(timeout=5)
    except RuntimeError:  # pragma: no cover
        pass
    duration_ms = round((time.monotonic() - started) * 1000, 2)

    stats = cg.stats(workspace.id)
    oom = stats.oom_kills > oom_before

    stdout_text = redactor.text(out_reader.text() if out_reader else "")
    stderr_text = redactor.text(err_reader.text() if err_reader else "")
    sig = None
    if exit_code is not None and exit_code < 0:
        sig = -exit_code
        exit_code = None

    result = ExecResult(
        exec_id=exec_id,
        argv=tuple(redactor.argv(spec.argv)),
        exit_code=exit_code,
        signal=sig,
        timed_out=timed_out,
        oom_killed=oom,
        stdout=stdout_text,
        stderr=stderr_text,
        stdout_truncated=bool(out_reader and out_reader.truncated),
        stderr_truncated=bool(err_reader and err_reader.truncated),
        duration_ms=duration_ms,
        started_at=start_wall,
        backend=getattr(backend, "name", "unknown"),
        error=spawn_error,
    )

    log.info(
        "execution finished",
        extra={
            "event": "execution.finished",
            "workspace": workspace.id,
            "exec_id": exec_id,
            "exec_args": redactor.argv(spec.argv)[:8],
            "exit_code": exit_code,
            "signal": sig,
            "timed_out": timed_out,
            "oom_killed": oom,
            "duration_ms": duration_ms,
            "stdout_bytes": len(result.stdout),
            "stderr_bytes": len(result.stderr),
            "peak_memory_bytes": stats.memory_peak,
            "backend": result.backend,
        },
    )
    return result


def _cgroup_mounted(target: Path) -> bool:
    """True when ``target`` already carries a mount (any source)."""
    try:
        for line in Path("/proc/self/mounts").read_text(encoding="utf-8").splitlines():
            parts = line.split()
            if len(parts) > 1 and parts[1] == str(target):
                return True
    except OSError:  # pragma: no cover
        pass
    return False


def _bind_cgroup_into_root(cg: Any, workspace: Any) -> None:
    """Bind ``<cgroup>/self-<id>`` to ``<root>/self-cgroup`` for the sandbox's lifetime.

    The bind is made **private** immediately after it is created: the host mount tree is a shared
    peer group, and leaving the bind shared lets every later bind propagate and multiply through the
    group (S-16).  Idempotent: an existing mount is left alone instead of stacked.
    """
    from ..core.environment import run_privileged

    layout = getattr(workspace, "layout", None)
    root = getattr(layout, "root", None)
    if root is None:
        return
    source = cg._path(workspace.id)  # noqa: SLF001 - the runner owns the manager
    target = Path(root) / "self-cgroup"
    run_privileged(["mkdir", "-p", str(target)], timeout=10)
    if _cgroup_mounted(target):
        return
    code, out = run_privileged(["mount", "--bind", str(source), str(target)], timeout=10)
    if code != 0:
        raise SandboxError("cgroup bind mount failed", output=(out or "").strip()[:200])
    # Stop mount propagation before anything else can stack on this mount (S-16 fix).
    code, out = run_privileged(["mount", "--make-private", str(target)], timeout=10)
    if code != 0:
        raise SandboxError("cgroup mount privatisation failed", output=(out or "").strip()[:200])
    run_privileged(["mount", "-o", "remount,bind,rw", str(target)], timeout=10)
    # A bind of a subtree of the shared cgroup2 mount can propagate copies *onto the source
    # directory itself* before it is privatised.  Remove any such copies: `umount` on a plain
    # directory fails immediately, and can only ever detach mounts stacked at that one path —
    # never the cgroup2 root mount above it.
    for _ in range(64):
        code, _ = run_privileged(["umount", "-l", str(source)], timeout=10)
        if code != 0:
            break
    log.info(
        "cgroup published into sandbox",
        extra={"event": "cgroup.bound", "workspace": workspace.id, "path": str(target)},
    )


def _terminate(proc: subprocess.Popen[bytes], workspace_id: str, cg: CgroupManager) -> None:
    """Kill the whole sandbox: process group first, then the cgroup (race-free)."""
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        pass
    try:
        proc.wait(timeout=5)
        return
    except subprocess.TimeoutExpired:
        pass
    # Escalate: SIGKILL the group and every process in the cgroup.
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    cg.kill(workspace_id)
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:  # pragma: no cover
        log.error(
            "process survived SIGKILL",
            extra={"event": "execution.unkillable", "workspace": workspace_id, "pid": proc.pid},
        )


@dataclass(slots=True)
class ExecutionArchive:
    """Writes execution output to a file under the workspace's log directory."""

    directory: Any
    max_bytes: int = 4 * 1024 * 1024

    def write(self, result: ExecResult) -> str | None:
        from pathlib import Path

        try:
            directory = Path(self.directory)
            directory.mkdir(parents=True, exist_ok=True)
            path = directory / f"{result.exec_id}.log"
            header = (
                f"# exec_id={result.exec_id}\n"
                f"# started_at={result.started_at}\n"
                f"# argv={result.argv!r}\n"
                f"# exit_code={result.exit_code} signal={result.signal} "
                f"timed_out={result.timed_out} oom_killed={result.oom_killed}\n"
                f"# duration_ms={result.duration_ms} backend={result.backend}\n"
            )
            body = header + "\n--- stdout ---\n" + result.stdout + "\n--- stderr ---\n" + result.stderr
            data = body.encode("utf-8", "replace")[: self.max_bytes]
            path.write_bytes(data)
            return str(path)
        except OSError as exc:  # pragma: no cover - disk full etc.
            log.warning(
                "could not archive execution output",
                extra={"event": "execution.archive_failed", "error": str(exc)},
            )
            return None


__all__ = ["run_sandboxed", "ExecutionArchive"]
