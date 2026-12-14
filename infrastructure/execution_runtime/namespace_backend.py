"""Namespace sandbox backend.

This is the isolation layer that actually runs untrusted code in this environment.  It composes only
primitives verified present during the audit (reports/hardware-inventory.md §5):

    unshare(CLONE_NEWNS|NEWPID|NEWUTS|NEWIPC)   private mount/pid/uts/ipc view
    mount --make-rprivate /                     no mount event escapes to the host
    read-only bind mounts                       /usr /bin /sbin /lib /lib64 (host toolchains, immutable)
    synthetic /etc                              minimal passwd/group/hosts/resolv.conf/nsswitch
    tmpfs /tmp,/run,/dev/shm                    bounded, nosuid, nodev
    overlay /usr/local                          image lower (ro) + workspace upper (private installs)
    bind project -> /workspace                  the ONLY persistent writable tree
    mknod                                       null/zero/random/urandom/tty only — no host devices
    private procfs                              control-plane PIDs are invisible
    Landlock                                    write-rights allowlist
    setpriv --no-new-privs                      kills setuid escalation (including sudo)
    cgroup v2                                   memory/pids/cpu limits, race-free kill
    env -i                                      nothing from the host environment leaks in

Argument passing
----------------
``sudo`` resets the environment, so the entry script receives everything it needs as positional
arguments, and the *payload* environment travels in a generated env-file that is sourced inside the
chroot after ``env -i`` has emptied the environment.  The payload command is likewise passed as
arguments — never interpolated into shell code.

Threat model and what is deliberately not covered: docs/architecture.md §4 and docs/security-model.md.
"""

from __future__ import annotations

import os
import shlex
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..core.environment import have_command, have_privilege
from ..core.logging import get_logger
from .backend import Capabilities, ExecResult, ExecSpec, register
from .cgroups import CgroupManager
from .env import build_sandbox_env

log = get_logger("execution.namespace")

#: Host paths bind-mounted read-only into every sandbox.
RO_BIND_SYSTEM = ("/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32")
ENTRY_SCRIPT_NAME = "self-entry.sh"
PAYLOAD_ENV_NAME = "payload.env"


@dataclass(frozen=True, slots=True)
class Layout:
    """Filesystem layout of a workspace on the host side."""

    base: Path          # var/workspaces/<id>
    root: Path          # <base>/root      sandbox rootfs
    project: Path       # <base>/project   persistent project tree
    state: Path         # <base>/state     private state (overlay upper, entry script, env file)
    logs: Path          # <base>/logs
    image: Path         # var/images/environments/<profile>

    @staticmethod
    def for_workspace(base: Path, image: Path) -> "Layout":
        return Layout(
            base=base,
            root=base / "root",
            project=base / "project",
            state=base / "state",
            logs=base / "logs",
            image=image,
        )


class SandboxPreparer:
    """Materialises and destroys the on-disk structure of a sandbox."""

    def __init__(
        self, layout: Layout, *, tmpfs_mb: int = 64,
        runtime_uid: int = 1000, runtime_gid: int = 1000,
        gateway_ip: str | None = None,
    ) -> None:
        self.layout = layout
        self.tmpfs_mb = tmpfs_mb
        self.runtime_uid = runtime_uid
        self.runtime_gid = runtime_gid
        # The workspace's own on-link gateway address; becomes the synthetic resolv.conf
        # nameserver (report S-9: the global gateway IP is unreachable from a workspace netns).
        self.gateway_ip = gateway_ip

    # -- creation -----------------------------------------------------------
    def prepare(self) -> None:
        root = self.layout.root
        for path in (
            root, self.layout.project, self.layout.state, self.layout.logs,
            root / "etc" / "ssl" / "certs", root / "dev" / "shm", root / "proc",
            root / "tmp", root / "run", root / "workspace", root / "home" / "dev",
            root / "usr" / "local", root / "opt" / "self",
            self.layout.state / "overlay-upper", self.layout.state / "overlay-work",
        ):
            path.mkdir(parents=True, exist_ok=True)
        self._write_etc()
        self._write_entry_script()

    def claim_project(self, owner_uid: int, owner_gid: int) -> None:
        """Return the project tree to the control plane before seeding.

        A workspace that is being re-prepared may already have its project tree owned by the sandbox
        uid; the control plane needs it back to write seed files.
        """
        from ..core.environment import run_privileged

        project = self.layout.project
        if not project.exists():
            return
        run_privileged(
            ["chown", "-R", f"{owner_uid}:{owner_gid}", str(project)], timeout=30
        )

    def finalise(self) -> None:
        """Apply ownership after any content has been seeded into the writable trees."""
        self._fix_ownership()

    def _fix_ownership(self) -> None:
        """Give the sandbox uid ownership of exactly the trees it may write.

        The host checkout is owned by the control-plane user (uid 1001 in this sandbox), while the
        payload runs as uid 1000, so without this the workspace would be read-only for its own owner.
        Only paths that are *inside* the sandbox are touched.
        """
        from ..core.environment import run_privileged

        root = self.layout.root
        targets = [
            self.layout.project,
            self.layout.state / "overlay-upper",
            self.layout.state / "overlay-work",
            self.layout.logs,
            root / "tmp",
            root / "run",
            root / "dev" / "shm",
            root / "home" / "dev",
            root / "workspace",
            root / "usr" / "local",
        ]
        uid = getattr(self, "runtime_uid", None)
        gid = getattr(self, "runtime_gid", None)
        if uid is None:
            return
        args = " ".join(f"'{t}'" for t in targets)
        run_privileged(["sh", "-c", f"chown -R {uid}:{gid} {args} 2>/dev/null || true"], timeout=30)

    def _write_etc(self) -> None:
        """Synthetic /etc: no host configuration, no sudoers, no ssh keys, no hostname identity."""
        etc = self.layout.root / "etc"
        files = {
            "passwd": "root:x:0:0:root:/root:/bin/sh\ndev:x:1000:1000:Developer:/home/dev:/bin/sh\n",
            "group": "root:x:0:\ndev:x:1000:\n",
            "hostname": "self-sandbox\n",
            "hosts": "127.0.0.1 localhost\n::1 localhost\n",
            "nsswitch.conf": "passwd: files\ngroup: files\nhosts: files dns\n",
            # Per-workspace gateway (S-9).  Note: no DNS stub currently listens on the gateway
            # (docs/security-model.md); name resolution inside workspaces is not implemented and
            # egress clients must use the HTTP proxy (NO_PROXY is empty).
            "resolv.conf": f"nameserver {self.gateway_ip or '10.77.0.1'}\noptions timeout:2 attempts:2\n",
            "profile": "export PS1='self:\\w$ '\n",
        }
        for name, content in files.items():
            target = etc / name
            target.write_text(content, encoding="utf-8")
            os.chmod(target, 0o644)
        # Copy (never bind) the CA bundle so a workspace cannot alter host trust.
        # Candidates are tried in order: the merged bundle, the provider-injected trust store, and
        # the hashed directory.  Missing this produced `ERR_CERT_AUTHORITY_INVALID` in the browser
        # because the egress proxy's TLS inspection certificate is provider-specific.
        dst = etc / "ssl" / "certs" / "ca-certificates.crt"
        candidates = (
            Path("/etc/ssl/certs/ca-certificates.crt"),
            Path("/e2b/certs/ca-certificates.crt"),
            Path("/usr/local/share/ca-certificates/ca-certificates.crt"),
        )
        copied: list[bytes] = []
        for candidate in candidates:
            try:
                if candidate.is_file():
                    copied.append(candidate.read_bytes())
            except OSError:  # pragma: no cover
                continue
        hashed = Path("/etc/ssl/certs")
        try:
            for entry in sorted(hashed.glob("*.pem"))[:200]:
                copied.append(entry.read_bytes())
        except OSError:  # pragma: no cover
            pass
        if copied:
            try:
                dst.write_bytes(b"\n".join(dict.fromkeys(copied)))
                os.chmod(dst, 0o644)
            except OSError:  # pragma: no cover
                pass
        # Point the conventional variables at the copied bundle inside the sandbox.
        for name, value in (
            ("SSL_CERT_FILE", "/etc/ssl/certs/ca-certificates.crt"),
            ("REQUESTS_CA_BUNDLE", "/etc/ssl/certs/ca-certificates.crt"),
            ("NODE_EXTRA_CA_CERTS", "/etc/ssl/certs/ca-certificates.crt"),
            ("CURL_CA_BUNDLE", "/etc/ssl/certs/ca-certificates.crt"),
            ("GIT_SSL_CAINFO", "/etc/ssl/certs/ca-certificates.crt"),
        ):
            write_env_line(etc, name, value)

    def _write_entry_script(self) -> None:
        """Always rewrite: the script is generated code, never user state."""
        script = self.layout.state / ENTRY_SCRIPT_NAME
        script.write_text(ENTRY_TEMPLATE, encoding="utf-8")
        os.chmod(script, 0o755)
        # Landlock enforcement helper, available inside the chroot at /opt/self/landlock_apply.py.
        helper_src = Path(__file__).resolve().parent.parent / "security" / "landlock_helper.py"
        helper_dst = self.layout.root / "opt" / "self" / "landlock_apply.py"
        if helper_src.exists():
            try:
                shutil.copyfile(helper_src, helper_dst)
                os.chmod(helper_dst, 0o755)
            except OSError:  # pragma: no cover
                pass

    def write_payload_env(self, env: dict[str, str]) -> Path:
        """Write ``NAME=value`` lines (shell-quoted) for the payload environment."""
        target = self.layout.state / PAYLOAD_ENV_NAME
        lines = [f"export {name}={shlex.quote(value)}" for name, value in sorted(env.items())]
        target.write_text("\n".join(lines) + "\n", encoding="utf-8")
        os.chmod(target, 0o600)
        return target

    # -- teardown -----------------------------------------------------------
    def teardown(self, *, keep_project: bool = True, keep_logs: bool = True) -> None:
        root = self.layout.root
        if root.exists():
            _unmount_all(root)
            _rmtree(root)
        if not keep_project:
            _rmtree(self.layout.project)
        if not keep_logs:
            _rmtree(self.layout.logs)
        _rmtree(self.layout.state)


def write_env_line(etc: Path, name: str, value: str) -> None:
    """Append a KEY=value line to the sandbox's environment defaults file."""
    target = etc / "self-env-defaults"
    with target.open("a", encoding="utf-8") as handle:
        handle.write(f"export {name}={value}\n")
    os.chmod(target, 0o644)


def _unmount_all(root: Path) -> None:
    """Lazily unmount everything under ``root`` (deepest first), tolerating failures."""
    try:
        mounts = [
            line.split()[1]
            for line in Path("/proc/mounts").read_text(encoding="utf-8").splitlines()
            if line.split()[1].startswith(str(root))
        ]
    except (OSError, IndexError):
        return
    if not mounts:
        return
    script = " ; ".join(f"umount -l {shlex.quote(m)} 2>/dev/null || true" for m in
                        sorted(mounts, key=len, reverse=True))
    from ..core.environment import run_privileged

    run_privileged(["sh", "-c", script], timeout=45)


def _rmtree(path: Path) -> None:
    if not path.exists():
        return
    try:
        shutil.rmtree(path)
    except (PermissionError, OSError):
        from ..core.environment import run_privileged

        run_privileged(["rm", "-rf", str(path)], timeout=90)


ENTRY_TEMPLATE = r"""#!/bin/sh
# SELF sandbox entry script — generated by the control plane, never user-supplied.
#
# Arguments:
#   1  payload uid            2  payload gid           3  sandbox root
#   4  project host path      5  overlay upper dir     6  overlay work dir
#   7  tmpfs MB               8  landlock (0|1)        9  landlock helper (path inside chroot)
#   10 payload env file       11 payload cwd            12 cgroup source dir (host) or "-"  13... command
#
# Values are positional because `sudo` resets the environment.  The payload environment is sourced
# inside the chroot after `env -i`, so the payload sees exactly what the control plane intended.
set -eu

RUN_UID="${1:?missing uid}"
RUN_GID="${2:?missing gid}"
R="${3:?missing sandbox root}"
PROJECT="${4:?missing project path}"
OVL_UPPER="${5:?missing overlay upper}"
OVL_WORK="${6:?missing overlay work}"
TMPFS_MB="${7:-64}"
APPLY_LANDLOCK="${8:-1}"
LANDLOCK_HELPER="${9:-/opt/self/landlock_apply.py}"
ENV_SRC="${10:?missing payload env file}"
PAYLOAD_CWD="${11:-/workspace}"
CGROUP_SRC="${12:--}"
# Must match the number of fixed arguments above (12), not 11: shifting one short left the cgroup path
# as $1 and every payload received it as its command name.
shift 12

fail() { echo "self-sandbox: $*" >&2; exit 96; }

# 1. Stop mount events from propagating back into the host namespace.
mount --make-rprivate / || fail "cannot privatise mount propagation"

# 2. Read-only bind mounts of the system trees that provide the toolchains.
for d in /usr /bin /sbin /lib /lib64 /lib32; do
    [ -e "$d" ] || continue
    mkdir -p "$R$d"
    mount --bind -o ro "$d" "$R$d" 2>/dev/null || mount --bind "$d" "$R$d" || fail "bind $d"
    mount -o remount,bind,ro "$R$d" 2>/dev/null || true
done

# 3. Private /proc (control-plane PIDs invisible), bounded tmpfs for /tmp, /run and /dev/shm.
mount -t proc proc "$R/proc" 2>/dev/null || fail "mount proc"

# 3b. The workspace's own cgroup directory is bind-mounted at $R/self-cgroup by the control plane
#     (runner.py, with private propagation against the host's shared mount group) before this script
#     runs; step 8 attaches the payload to it.  It cannot be done here in the `ip netns exec` case:
#     that command replaces /sys with a fresh sysfs, so the cgroup source path does not exist in this
#     namespace.  /sys itself is deliberately never mounted into the chroot, so the payload cannot
#     read host device or hardware information and cannot see another workspace's cgroup.
mount -t tmpfs -o "size=${TMPFS_MB}m,nosuid,nodev" tmpfs "$R/tmp" || fail "mount /tmp"
mount -t tmpfs -o "size=16m,nosuid,nodev,noexec" tmpfs "$R/run" 2>/dev/null || true

# 4. Private, writable /usr/local: overlay (lower = image, upper = this workspace's state).
if ! mount -t overlay overlay \
        -o "lowerdir=$R/usr/local,upperdir=$OVL_UPPER,workdir=$OVL_WORK" "$R/usr/local" 2>/dev/null; then
    mount -t tmpfs -o "size=512m,nosuid" tmpfs "$R/usr/local" 2>/dev/null || true
fi

# 5. Minimal device nodes: no host devices, no /dev/mem, no block devices, no /dev/kvm.
if [ -d "$R/dev" ]; then
    mknod -m 666 "$R/dev/null"    c 1 3 2>/dev/null || true
    mknod -m 666 "$R/dev/zero"    c 1 5 2>/dev/null || true
    mknod -m 666 "$R/dev/full"    c 1 7 2>/dev/null || true
    mknod -m 666 "$R/dev/random"  c 1 8 2>/dev/null || true
    mknod -m 666 "$R/dev/urandom" c 1 9 2>/dev/null || true
    mknod -m 666 "$R/dev/tty"     c 5 0 2>/dev/null || true
    mount -t tmpfs -o "size=64m,nosuid,nodev" tmpfs "$R/dev/shm" 2>/dev/null || true
fi

# 6. The only persistent writable tree.
mount --bind "$PROJECT" "$R/workspace" || fail "cannot bind project into the sandbox"

# 7. Deliver the payload environment inside the (already mounted) /run tmpfs.
cp "$ENV_SRC" "$R/run/self-env" || fail "cannot stage payload environment"
# Readable by the payload uid (not world-readable): the file holds the workspace's environment.
chown "$RUN_UID:$RUN_GID" "$R/run/self-env" 2>/dev/null || true
chmod 600 "$R/run/self-env"

# 8. Join the workspace cgroup.
#
#    This has to happen *here*, not in the control plane.  `unshare --pid --fork` puts this script in a
#    new PID namespace where it is PID 1, but the pid the control plane holds is the (already exited)
#    `sudo`/`unshare` wrapper.  Attaching that pid silently succeeded and the memory/CPU limits applied
#    to nothing at all.  Writing this shell's own pid to cgroup.procs from inside the namespace is the
#    only reliable way to attach the process that actually runs the payload.
#
#  The cgroup leaf is bind-mounted at $R/self-cgroup by the control plane (runner.py
#  _bind_cgroup_into_root, with private propagation) before this script runs.  It cannot be mounted
#  from inside this script: a bind of a subtree of the (shared) cgroup2 mount joins the host's mount
#  peer group and every per-exec bind propagates and multiplies there (S-16).  It also cannot be
#  mounted when `ip netns exec` is in the pipeline at all: that command replaces /sys with a fresh
#  sysfs, so the cgroup source path does not exist there.  When /sys does survive (no netns), the
#  source path is used directly — no mount needed.  The write is attempted unconditionally: this
#  script runs as root (before `setpriv` drops privileges).  Do not gate on `-w`: `test -w` is
#  evaluated against the *current* uid and is a misleading proxy.
if [ -f "$R/self-cgroup/cgroup.procs" ]; then
    if ! printf '%s' "$$" > "$R/self-cgroup/cgroup.procs" 2>/dev/null; then
        echo "SELF-WARNING: could not join cgroup; resource limits will NOT apply" >&2
    fi
elif [ "$CGROUP_SRC" != "-" ] && [ -f "$CGROUP_SRC/cgroup.procs" ]; then
    if ! printf '%s' "$$" > "$CGROUP_SRC/cgroup.procs" 2>/dev/null; then
        echo "SELF-WARNING: could not join cgroup; resource limits will NOT apply" >&2
    fi
else
    echo "SELF-WARNING: no cgroup for this workspace; resource limits will NOT apply" >&2
fi

# 9. Enter the sandbox: empty environment, optional Landlock, then drop privileges and exec.
if [ "$APPLY_LANDLOCK" = "1" ] && [ -f "$R$LANDLOCK_HELPER" ]; then
    exec chroot "$R" /usr/bin/env -i /usr/bin/python3 "$LANDLOCK_HELPER" \
        --uid "$RUN_UID" --gid "$RUN_GID" --cwd "$PAYLOAD_CWD" -- "$@"
fi

# `env -i` clears the environment; the payload environment is then sourced from /run/self-env by a
# small wrapper that execs the payload.  `set -a` exports every assignment from the env file.
exec chroot "$R" /bin/sh -c '
set -eu
set -a
[ -f /etc/self-env-defaults ] && . /etc/self-env-defaults
. /run/self-env
set +a
cd "${SELF_CWD:-/workspace}" 2>/dev/null || cd /
exec setpriv --no-new-privs --reuid="$SELF_UID" --regid="$SELF_GID" --clear-groups -- "$@"
' self-sandbox "$@"
"""

# The plain path needs the uid/gid in the environment file; the Landlock helper takes them as flags.


@register("namespace")
class NamespaceBackend:
    """The default isolation backend on a Linux host without KVM."""

    name = "namespace"

    def __init__(self, *, cgroups: CgroupManager | None = None) -> None:
        self.cgroups = cgroups or CgroupManager()

    # -- capability ---------------------------------------------------------
    def capabilities(self) -> Capabilities:
        caps = probe_host()
        problems: list[str] = []
        if not caps["privileges"]:
            problems.append("root or passwordless sudo is required to create mount/pid namespaces")
        if not caps["namespaces"]:
            problems.append("unshare(CLONE_NEWNS|CLONE_NEWPID) is not permitted")
        if not caps["cgroups"]:
            problems.append("cgroup v2 with a writable root is required for resource limits")
        notes: list[str] = []
        if not caps["netns"]:
            notes.append("network namespaces unavailable: egress control will be disabled")
        if not caps["landlock"]:
            notes.append("Landlock unavailable: filesystem write allowlist is not enforced")
        return Capabilities(
            name=self.name,
            available=not problems,
            reason="; ".join(problems) if problems else None,
            filesystem_isolation=caps["namespaces"],
            pid_isolation=caps["namespaces"],
            network_isolation=caps["netns"],
            resource_limits=caps["cgroups"],
            privilege_drop=True,
            landlock=caps["landlock"],
            seccomp=have_command("gcc"),
            notes=tuple(notes),
        )

    # -- argv generation ----------------------------------------------------
    def build_entry_script(
        self, workspace: Any, spec: ExecSpec, *, netns: str | None = None,
        payload_env_file: Path | None = None,
    ) -> list[str]:
        """Return the argv that launches the sandbox.

        ``spec.argv`` here is expected to already contain the trailing payload command (the runner
        prepends uid/gid-free structure; see :func:`infrastructure.execution_runtime.runner.run_sandboxed`).
        """
        layout: Layout = workspace.layout
        entry = layout.state / ENTRY_SCRIPT_NAME
        # Refresh generated artefacts on every execution so a code change never needs a rebuild of
        # the workspace (they are derived files, not user state).
        preparer = getattr(workspace, "preparer", None) or SandboxPreparer(
            layout,
            runtime_uid=getattr(workspace, "runtime_uid", 1000),
            runtime_gid=getattr(workspace, "runtime_gid", 1000),
        )
        preparer._write_entry_script()
        env_file = payload_env_file or (layout.state / PAYLOAD_ENV_NAME)

        # Namespace creation is the whole point: without it the payload would run in the host's
        # mount/PID/UTS/IPC view.  `--fork` makes the entry script PID 1 of the new PID namespace.
        unshare = [
            "unshare", "--mount", "--pid", "--fork", "--uts", "--ipc",
            "--propagation", "private",
        ]
        if not netns:
            # No workspace network namespace means *no network at all*: `--net` creates a fresh,
            # empty network namespace (loopback down) instead of silently keeping the host's.  The
            # old behaviour — omitting the network namespace entirely — ran the payload in the HOST
            # network namespace, where `use_network: false` gave *full* host internet access and
            # reachability of every host-local service, i.e. disabling network isolation bypassed
            # the egress allowlist (reports/security-hardening-report.md S-1).  Fail closed.
            unshare.append("--net")
        unshare.append("--")
        # Privilege escalation lives in exactly one place (core.environment); building the prefix by
        # hand here would duplicate that knowledge and skip its sudo availability precheck.
        from ..core.environment import privilege_prefix

        prefix: list[str] = privilege_prefix()
        if netns:
            # `ip netns exec NAME --` makes ip treat "--" as the program to run; no separator here.
            prefix += ["ip", "netns", "exec", netns]
        prefix += unshare
        argv = prefix + [
            str(entry),
            str(getattr(workspace, "runtime_uid", 1000)),
            str(getattr(workspace, "runtime_gid", 1000)),
            str(layout.root),
            str(layout.project),
            str(layout.state / "overlay-upper"),
            str(layout.state / "overlay-work"),
            "64",
            "1" if getattr(workspace, "landlock", True) else "0",
            "/opt/self/landlock_apply.py",
            str(env_file),
            spec.cwd or "/workspace",
            # The entry script attaches its own pid to this directory (see ENTRY_TEMPLATE step 8).
            str(self.cgroups._path(workspace.id))  # noqa: SLF001 - backend owns its manager
            if getattr(self, "cgroups", None) is not None
            else "-",
        ]
        for arg in spec.argv:
            if not isinstance(arg, str):
                raise ValueError("argv entries must be strings")
            argv.append(arg)
        return argv

    # -- execution ----------------------------------------------------------
    def execute(self, workspace: Any, spec: ExecSpec, *, netns: str | None = None) -> ExecResult:
        from .runner import run_sandboxed  # local import avoids a cycle

        # The proxy URL is resolved from the workspace's network plan so every execution that has
        # egress also has the *only* route to it pre-configured.
        proxy_url = getattr(workspace, "proxy_url", None)
        git_credentials = None
        if getattr(workspace, "allow_git_credentials", False):
            import os

            git_credentials = {
                name: os.environ[name]
                for name in ("GITHUB_TOKEN", "GH_TOKEN")
                if os.environ.get(name)
            }
            if git_credentials:
                log.warning(
                    "injecting git credentials into workspace (explicitly allowed)",
                    extra={"event": "security.git_credentials_injected",
                           "workspace": getattr(workspace, "id", None)},
                )
        return run_sandboxed(
            self, workspace, spec, netns=netns,
            proxy_url=proxy_url, git_credentials=git_credentials,
        )

    def teardown(self, workspace: Any) -> None:
        try:
            self.cgroups.destroy(workspace.id)
        except Exception as exc:  # pragma: no cover - best effort
            log.warning(
                "cgroup teardown failed",
                extra={"event": "cgroup.teardown_failed", "workspace": workspace.id,
                       "error": str(exc)},
            )


# ---------------------------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------------------------

def probe_host() -> dict[str, bool]:
    from ..core.environment import (
        cgroup_writable,
        landlock_supported,
        namespaces_supported,
        netns_supported,
    )

    return {
        "privileges": have_privilege(),
        "namespaces": namespaces_supported(),
        "netns": netns_supported(),
        "cgroups": cgroup_writable(),
        "landlock": landlock_supported(),
    }


def sandbox_environment(
    workspace: Any,
    spec: ExecSpec,
    *,
    proxy_url: str | None,
    git_credentials: dict[str, str] | None,
) -> dict[str, str]:
    """Environment the *payload* sees (allowlisted, scrubbed, optional proxy)."""
    return build_sandbox_env(
        workspace_id=workspace.id,
        extra=dict(spec.env),
        proxy_url=proxy_url,
        git_credentials=git_credentials,
    )


def host_script_environment(workspace: Any, spec: ExecSpec) -> dict[str, str]:
    """Environment for the ``sudo``/entry-script process itself (only PATH matters)."""
    return {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }


__all__ = [
    "NamespaceBackend",
    "SandboxPreparer",
    "Layout",
    "probe_host",
    "sandbox_environment",
    "host_script_environment",
    "ENTRY_TEMPLATE",
    "RO_BIND_SYSTEM",
    "ENTRY_SCRIPT_NAME",
    "PAYLOAD_ENV_NAME",
]
