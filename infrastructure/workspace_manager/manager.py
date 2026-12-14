"""Workspace lifecycle orchestration.

This module is the seam between the control plane and the execution plane.  It owns:

* the persisted state machine (SQLite) and its legal transitions,
* the on-disk layout of a workspace (rootfs, project, logs, state),
* the network namespace and its egress policy binding,
* cgroup creation/teardown,
* and the audit trail for every action.

It never talks to a backend directly: isolation is delegated to the `Runtime` protocol, so the same
manager drives the namespace backend here and a Firecracker backend on a KVM host.

Lifecycle
---------
``create``  → record (``defined``) → materialise image + rootfs + netns + cgroup → ``ready``
``start``   → prepare if needed → ``ready``
``exec``    → ``running`` → run → ``ready``
``stop``    → tear down processes and netns, keep project → ``stopped``
``remove``  → tear everything down, delete project unless preserved → ``removed``
``snapshot``→ archive ``project/`` (independent of run state)
"""

from __future__ import annotations

import json
import shutil
import tarfile
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from ..core.config import Settings
from ..core.errors import (
    ConflictError,
    NotFoundError,
    ResourceExhaustedError,
    SandboxError,
    ValidationError,
)
from ..core.environment import run_privileged
from ..core.ids import PREFIX_SNAPSHOT, PREFIX_WORKSPACE, new_id
from ..core.logging import get_logger, log_event
from ..core.paths import dir_size, resolve_under, state_root
from ..core.redact import default_redactor
from ..execution_runtime.backend import ExecResult, ExecSpec, Runtime, select
from ..execution_runtime.cgroups import CgroupLimits, CgroupManager
from ..execution_runtime.namespace_backend import Layout, SandboxPreparer
from ..networking.netns import NetworkManager, NetPlan, plan_for
from ..networking.policy import Allowlist, PolicyEngine
from ..orchestration.profiles import ProfileRegistry
from ..storage.sqlite import Database
from .models import Workspace, WorkspaceSpec, WorkspaceState

log = get_logger("workspace.manager")


def _utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


@dataclass(slots=True)
class WorkspaceHandle:
    """A `Workspace` plus everything the execution plane needs to run it."""

    workspace: Workspace
    layout: Layout
    preparer: SandboxPreparer
    profile_name: str
    profile_env: dict[str, str]
    net_plan: NetPlan | None

    # -- convenience proxies (kept small; the runtime reads these) ----------
    @property
    def id(self) -> str:
        return self.workspace.id

    @property
    def cwd_host(self) -> str:
        return str(self.layout.base)

    @property
    def project_dir(self) -> Path:
        return self.layout.project

    @property
    def runtime_uid(self) -> int:
        return self._runtime_uid

    @property
    def runtime_gid(self) -> int:
        return self._runtime_gid

    @property
    def landlock(self) -> bool:
        return self._landlock

    @property
    def allow_git_credentials(self) -> bool:
        return self.workspace.allow_git_credentials

    @property
    def proxy_url(self) -> str | None:
        """The egress gateway URL this workspace must use (None when networking is off)."""
        if self.net_plan is None:
            return None
        return self.net_plan.proxy_url

    _runtime_uid: int = 1000
    _runtime_gid: int = 1000
    _landlock: bool = True


class WorkspaceManager:
    """Creates, runs, snapshots and destroys workspaces."""

    def __init__(
        self,
        settings: Settings,
        *,
        database: Database | None = None,
        runtime: Runtime | None = None,
        profiles: ProfileRegistry | None = None,
        cgroups: CgroupManager | None = None,
        networks: NetworkManager | None = None,
        proxy_url_for: Any = None,
    ) -> None:
        self.settings = settings
        self.settings.ensure_directories()
        self.db = database or Database(settings.paths.state_db)
        self.profiles = profiles or ProfileRegistry(settings.paths.config_dir.parent / "environments")
        self.cgroups = cgroups or CgroupManager()
        self.networks = networks or NetworkManager(subnet_base=settings.network.subnet_base)
        self._runtime = runtime
        self._proxy_url_for = proxy_url_for  # callable(plan) -> str | None
        self._gateway = None                 # optional shared EgressGateway (see start_gateway)
        self._allowlist = Allowlist.load(settings.network.allowlist_file)
        # Serialises the name-check + network-index allocation + record insert in create():
        # without it two concurrent creates can pick the same net_index (TOCTOU against the DB)
        # and then race over the same netns/veth/subnet (report S-6).
        self._create_lock = threading.Lock()

    # -- infrastructure accessors ------------------------------------------
    @property
    def runtime(self) -> Runtime:
        if self._runtime is None:
            self._runtime = select(self.settings)
        return self._runtime

    def backend_name(self) -> str:
        try:
            return getattr(self.runtime, "name", "unknown")
        except Exception as exc:  # pragma: no cover
            log.error("backend selection failed", extra={"event": "backend.select_failed",
                                                         "error": str(exc)})
            return "unavailable"

    def workspace_id_for_client(self, ip: str) -> str | None:
        """Map a client's source IP to the workspace whose network namespace owns it.

        The egress gateway derives workspace identity from the TCP source address of each
        connection (report S-3): only a workspace's own netns can originate a connection from its
        allocated subnet, so this mapping — not any request header — is authoritative.
        """
        import ipaddress

        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        for row in self.db.query(
            "SELECT id, net_index FROM workspaces "
            "WHERE net_index IS NOT NULL AND state != 'removed'"
        ):
            try:
                plan = plan_for(str(row["id"]), int(row["net_index"]),
                                self.settings.network.subnet_base)
            except Exception:  # pragma: no cover - defensive
                continue
            if str(addr) in {plan.gateway_ip, plan.workspace_ip}:
                return str(row["id"])
            try:
                if addr in ipaddress.ip_network(plan.subnet, strict=False):
                    return str(row["id"])
            except ValueError:  # pragma: no cover
                continue
        return None

    def policy_for(self, workspace_id: str | None) -> PolicyEngine:
        profile = None
        if workspace_id:
            record = self._get_or_none(workspace_id)
            profile = record.profile if record else None
        return PolicyEngine(
            _ProfileScopedAllowlist(self._allowlist, profile),
            allow_all=self.settings.network.allow_all,
            allow_private=self.settings.network.allow_private_targets,
        )

    # -- egress gateway -----------------------------------------------------
    def attach_gateway(self, gateway: Any) -> None:
        """Attach a running `EgressGateway` (the manager will open per-workspace listeners).

        The gateway object listens on the wildcard address by default; each workspace needs its own
        listener bound to the workspace's *gateway* address (``10.77.x.y``) because the inside of the
        workspace namespace has a blackhole route for every other private address.
        """
        self._gateway = gateway
        self._enable_nonlocal_bind()

    def _enable_nonlocal_bind(self) -> bool:
        """Allow binding a workspace's gateway address (a non-local IP on the host).

        The workspace namespace blackholes every private range except its own gateway, so the only
        address it can reach is ``10.77.x.y`` — which the host does not own.  ``ip_nonlocal_bind``
        lets the proxy listen there.  Documented in docs/operations.md; harmless when unavailable
        (the proxy then only works if the address happens to be local).
        """
        from ..core.environment import run_privileged

        try:
            code, _ = run_privileged(
                ["sh", "-c", "echo 1 > /proc/sys/net/ipv4/ip_nonlocal_bind"], timeout=10
            )
            if code == 0:
                return True
        except Exception:  # pragma: no cover
            pass
        log.warning(
            "cannot enable ip_nonlocal_bind; workspace egress may be unavailable",
            extra={"event": "network.nonlocal_bind_unavailable"},
        )
        return False

    def ensure_gateway_listener(self, plan: NetPlan) -> bool:
        """Open (idempotently) a listener on ``plan.gateway_ip`` for one workspace.

        The workspace's blackhole routes leave exactly one reachable address: its gateway.  So the
        proxy must accept connections *on that address*, which requires binding a non-local IP
        (``net.ipv4.ip_nonlocal_bind``; enabled by the network layer when possible).
        """
        gateway = self._gateway
        if gateway is None:
            return False
        add_bind = getattr(gateway, "add_bind", None)
        if add_bind is None:
            return False
        return bool(add_bind(plan.gateway_ip))

    def close_gateway_listener(self, gateway_ip: str) -> None:
        """Listeners are cheap and reusable; only closed when the whole gateway is stopped."""
        return None

    # -- persistence helpers ------------------------------------------------
    def _save(self, workspace: Workspace) -> Workspace:
        row = workspace.to_row()
        columns = ", ".join(row)
        placeholders = ", ".join("?" for _ in row)
        updates = ", ".join(f"{k}=excluded.{k}" for k in row if k != "id")
        self.db.execute(
            f"INSERT INTO workspaces ({columns}) VALUES ({placeholders}) "
            f"ON CONFLICT(id) DO UPDATE SET {updates}",
            tuple(row.values()),
        )
        return workspace

    def _get_or_none(self, workspace_id: str) -> Workspace | None:
        row = self.db.query_one("SELECT * FROM workspaces WHERE id = ?", (workspace_id,))
        return Workspace.from_row(row) if row else None

    def get(self, workspace_id: str) -> Workspace:
        workspace = self._get_or_none(workspace_id)
        if workspace is None:
            raise NotFoundError("workspace not found", workspace=workspace_id)
        return workspace

    def resolve(self, ref: str) -> Workspace:
        """Accept a full id or an unambiguous name."""
        workspace = self._get_or_none(ref)
        if workspace is not None:
            return workspace
        rows = self.db.query(
            "SELECT * FROM workspaces WHERE name = ? AND state != 'removed'", (ref,)
        )
        if not rows:
            raise NotFoundError("workspace not found", workspace=ref)
        if len(rows) > 1:
            raise ConflictError(
                "workspace name is ambiguous; use the id", workspace=ref,
                candidates=[r["id"] for r in rows],
            )
        return Workspace.from_row(rows[0])

    def list(self, *, include_removed: bool = False) -> list[Workspace]:
        query = "SELECT * FROM workspaces"
        if not include_removed:
            query += " WHERE state != 'removed'"
        query += " ORDER BY created_at DESC"
        return [Workspace.from_row(row) for row in self.db.query(query)]

    # -- layout -------------------------------------------------------------
    def image_dir(self, profile: str) -> Path:
        return self.settings.paths.env_dir / profile

    def materialise_image(self, profile: str) -> Path:
        """Create the environment image directory for a profile (idempotent)."""
        directory = self.image_dir(profile)
        for sub in ("usr/local", "opt", "share"):
            (directory / sub).mkdir(parents=True, exist_ok=True)
        marker = directory / "profile.json"
        if not marker.exists():
            definition = self.profiles.load(profile)
            marker.write_text(
                json.dumps(
                    {
                        "profile": definition.name,
                        "description": definition.description,
                        "base": definition.base,
                        "materialised_at": _utcnow(),
                        "toolchains": [t.as_dict() for t in definition.toolchains],
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
        return directory

    def layout_for(self, workspace: Workspace) -> Layout:
        base = resolve_under(self.settings.paths.workspaces, workspace.id)
        return Layout.for_workspace(base, self.image_dir(workspace.profile))

    def handle(self, workspace: Workspace) -> WorkspaceHandle:
        layout = self.layout_for(workspace)
        preparer = SandboxPreparer(
            layout,
            runtime_uid=self.settings.runtime.workspace_uid,
            runtime_gid=self.settings.runtime.workspace_gid,
            tmpfs_mb=self.settings.limits.tmpfs_mb,
        )
        handle = WorkspaceHandle(
            workspace=workspace,
            layout=layout,
            preparer=preparer,
            profile_name=workspace.profile,
            profile_env=self.profiles.merged_env(workspace.profile),
            net_plan=self._plan_for(workspace),
        )
        handle._runtime_uid = self.settings.runtime.workspace_uid
        handle._runtime_gid = self.settings.runtime.workspace_gid
        handle._landlock = self.settings.runtime.landlock
        return handle

    def _plan_for(self, workspace: Workspace) -> NetPlan | None:
        if workspace.net_index is None:
            return None
        return plan_for(
            workspace.id, workspace.net_index, self.settings.network.subnet_base
        )

    # -- lifecycle: create --------------------------------------------------
    def create(self, spec: WorkspaceSpec, *, start: bool = True) -> Workspace:
        spec.validate()
        definition = self.profiles.load(spec.profile)  # raises NotFoundError for a bad profile

        # Name check, network-index allocation and the record insert must be atomic with respect
        # to concurrent creates (report S-6: duplicate net_index led to netns/veth collisions and
        # cross-deleted subnets).
        with self._create_lock:
            existing = self.db.query(
                "SELECT id FROM workspaces WHERE name = ? AND state != 'removed'", (spec.name,)
            )
            if existing:
                raise ConflictError("a workspace with that name already exists", name=spec.name,
                                    workspace=existing[0]["id"])
            self._check_concurrency()

            limits = self.settings.limits
            workspace = Workspace(
                id=new_id(PREFIX_WORKSPACE),
                name=spec.name,
                profile=spec.profile,
                state=WorkspaceState.DEFINED,
                created_at=_utcnow(),
                updated_at=_utcnow(),
                memory_mb=min(spec.memory_mb or limits.memory_mb, max(limits.memory_mb, 4096)),
                pids_max=spec.pids_max or limits.pids_max,
            cpu_quota=spec.cpu_quota or limits.cpu_quota,
            # S-7: a spec that does not want networking gets no network index and therefore no
            # netns; executions then run in an empty network namespace (offline).
            net_index=self._next_net_index() if spec.network else None,
                netns=None,
                allow_git_credentials=spec.allow_git_credentials,
                description=spec.description,
                labels=dict(spec.labels),
                metadata={"definition_toolchains": len(definition.toolchains)},
            )
            self._save(workspace)
        log_event(
            log, 20, "workspace.created", "workspace record created",
            workspace=workspace.id, profile=workspace.profile, name=workspace.name,
        )
        self.db.record_audit(
            "workspace.create", workspace=workspace.id,
            payload={"name": workspace.name, "profile": workspace.profile,
                     "memory_mb": workspace.memory_mb},
        )

        try:
            self._prepare(workspace)
            workspace = self._set_state(self.get(workspace.id), WorkspaceState.READY)
        except Exception as exc:
            self._set_state(self.get(workspace.id), WorkspaceState.ERROR, error=str(exc))
            raise
        if start:
            workspace = self.start(workspace.id)
        return workspace

    def _next_net_index(self) -> int:
        rows = self.db.query(
            "SELECT net_index FROM workspaces WHERE net_index IS NOT NULL AND state != 'removed'"
        )
        used = {int(row["net_index"]) for row in rows if row["net_index"] is not None}
        for candidate in range(0, 4000):
            if candidate not in used:
                return candidate
        raise ResourceExhaustedError("no free network index available")

    def _check_concurrency(self) -> None:
        active = self.db.query(
            "SELECT COUNT(*) AS n FROM workspaces WHERE state IN ('ready','running')"
        )
        count = int(active[0]["n"]) if active else 0
        if count >= self.settings.limits.max_concurrent:
            raise ResourceExhaustedError(
                f"maximum of {self.settings.limits.max_concurrent} active workspace(s) reached "
                "on this host (limits.max_concurrent)",
                active=count,
            )

    def _prepare(self, workspace: Workspace) -> None:
        """Materialise filesystem, cgroup and network namespace."""
        image = self.materialise_image(workspace.profile)
        layout = self.layout_for(workspace)
        plan = self._plan_for(workspace)
        preparer = SandboxPreparer(
            layout,
            runtime_uid=self.settings.runtime.workspace_uid,
            runtime_gid=self.settings.runtime.workspace_gid,
            tmpfs_mb=self.settings.limits.tmpfs_mb,
            gateway_ip=plan.gateway_ip if plan else None,
        )
        preparer.prepare()
        import os

        preparer.claim_project(os.getuid(), os.getgid())
        self._seed_project(workspace, layout)
        # Ownership is applied last: the control plane writes the seed files as its own uid.
        preparer.finalise()

        self.cgroups.create(
            workspace.id,
            CgroupLimits(
                memory_mb=workspace.memory_mb,
                pids_max=workspace.pids_max,
                cpu_quota=workspace.cpu_quota,
            ),
        )

        netns = None
        if self.settings.network.enabled and workspace.net_index is not None:
            plan = plan_for(workspace.id, workspace.net_index, self.settings.network.subnet_base)
            try:
                self.networks.create(plan)
                self.ensure_gateway_listener(plan)
                netns = plan.ws_netns
            except Exception as exc:
                # Network isolation is a security property; a workspace without it must not start
                # unless the operator explicitly disabled networking.
                raise SandboxError(
                    "cannot establish workspace network isolation", error=str(exc)
                ) from exc
        if netns:
            updated = self._get_or_none(workspace.id)
            if updated is not None:
                from dataclasses import replace as _replace

                self._save(_replace(updated, netns=netns))

    def _seed_project(self, workspace: Workspace, layout: Layout) -> None:
        """Give a new workspace a minimal, self-describing project tree."""
        project = layout.project
        project.mkdir(parents=True, exist_ok=True)
        marker = project / ".self-workspace.json"
        if marker.exists():
            return  # already seeded: never overwrite user content
        readme = project / "README.md"
        if not readme.exists():
            readme.write_text(
                f"""# Workspace: {workspace.name}

- id: `{workspace.id}`
- profile: `{workspace.profile}`
- created: {workspace.created_at}

This directory is the **only persistent writable tree** inside the sandbox.  It is mounted at
`/workspace`.  Everything else (system binaries, `/etc`, `/tmp`) is read-only or disposable.

Run commands with:

```bash
self exec {workspace.id} -- <command>
```

Files written here survive `stop`/`start` and are included in snapshots.
""",
                encoding="utf-8",
            )
        marker.write_text(
            json.dumps(
                {"id": workspace.id, "name": workspace.name, "profile": workspace.profile},
                indent=2,
            ),
            encoding="utf-8",
        )

    # -- lifecycle: transitions --------------------------------------------
    def _set_state(self, workspace: Workspace, state: WorkspaceState,
                   *, error: str | None = None) -> Workspace:
        updated = workspace.transition(state, error=error, timestamp=_utcnow())
        self._save(updated)
        log_event(
            log, 20, "workspace.state", f"workspace {state.value}",
            workspace=updated.id, state=state.value, error=error,
        )
        return updated

    def start(self, workspace_id: str) -> Workspace:
        workspace = self.get(workspace_id)
        if workspace.state is WorkspaceState.RUNNING:
            return workspace
        if workspace.state is WorkspaceState.REMOVED:
            raise ConflictError("workspace has been removed", workspace=workspace_id)
        try:
            self._prepare(workspace)
            workspace = self._set_state(self.get(workspace_id), WorkspaceState.READY)
        except Exception as exc:
            self._set_state(self.get(workspace_id), WorkspaceState.ERROR, error=str(exc))
            raise
        self.db.record_audit("workspace.start", workspace=workspace.id)
        return workspace

    def stop(self, workspace_id: str) -> Workspace:
        workspace = self.get(workspace_id)
        if workspace.state in (WorkspaceState.REMOVED, WorkspaceState.STOPPED):
            return workspace
        self.cgroups.kill(workspace.id)
        plan = self._plan_for(workspace)
        if plan is not None:
            self.close_gateway_listener(plan.gateway_ip)
        self.networks.teardown(workspace.id)
        layout = self.layout_for(workspace)
        # The runner bind-mounts the workspace cgroup into the rootfs at root/self-cgroup, and a cgroup
        # that is still mounted cannot be removed (rmdir -> EBUSY). Teardown unmounts the rootfs and must
        # therefore run *before* destroy(). When the rootfs is kept, release just the mount.
        if not self.settings.runtime.keep_stopped_rootfs:
            SandboxPreparer(layout).teardown(keep_project=True, keep_logs=True)
        else:
            self._release_cgroup_mount(layout)
        self.cgroups.destroy(workspace.id)
        workspace = self._set_state(self.get(workspace_id), WorkspaceState.STOPPED)
        self.db.record_audit("workspace.stop", workspace=workspace.id)
        return workspace

    def remove(self, workspace_id: str, *, preserve_project: bool = False) -> Workspace:
        workspace = self.get(workspace_id)
        if workspace.state is WorkspaceState.REMOVED:
            return workspace
        self.cgroups.kill(workspace.id)
        plan = self._plan_for(workspace)
        if plan is not None:
            self.close_gateway_listener(plan.gateway_ip)
        self.networks.teardown(workspace.id)
        layout = self.layout_for(workspace)
        # Unmount before destroy(), for the reason given in stop(). This was a real leak: every removed
        # workspace left a stale self-ws-* cgroup, reported only as a WARNING.
        self._release_cgroup_mount(layout)
        self.cgroups.destroy(workspace.id)
        if preserve_project:
            export_dir = self.settings.paths.artifacts / "preserved" / workspace.id
            export_dir.mkdir(parents=True, exist_ok=True)
            if layout.project.exists():
                shutil.copytree(layout.project, export_dir / "project", dirs_exist_ok=True)
            log_event(log, 20, "workspace.preserved", "project preserved",
                      workspace=workspace.id, path=str(export_dir))
        SandboxPreparer(layout).teardown(keep_project=preserve_project, keep_logs=False)
        if not preserve_project:
            try:
                shutil.rmtree(layout.base, ignore_errors=True)
            except OSError:  # pragma: no cover
                pass
        workspace = self._set_state(self.get(workspace_id), WorkspaceState.REMOVED)
        self.db.record_audit(
            "workspace.remove", workspace=workspace.id, payload={"preserved": preserve_project}
        )
        return workspace

    def _release_cgroup_mount(self, layout: Any) -> None:
        """Unmount every mount under the workspace root, so the cgroup can be removed.

        The execution entry script bind-mounts the workspace's cgroup leaf into the sandbox root at
        ``root/self-cgroup`` so a process inside the namespace can add itself to its own cgroup (see
        ``ENTRY_TEMPLATE`` step 3b and § N-15 in ``reports/implementation-notes.md``). A cgroup that is
        still bind-mounted **cannot be removed**: ``rmdir`` returns ``EBUSY``.

        Teardown of the rootfs already unmounts these, but ``remove()`` used to destroy the cgroup before
        tearing anything down, so every removed workspace leaked its ``self-ws-*`` cgroup directory. The
        only visible symptom was a WARNING (``cgroup.destroy_deferred``), which is why it read as
        cosmetic; it made ``scripts/recovery/recover.sh`` find debris after ordinary use, not just after
        crashes.

        Best effort by design: failing workspace removal would be worse than a leaked cgroup that the
        recovery script can find.
        """
        root = Path(getattr(layout, "root", "") or "")
        if not str(root) or not root.exists():
            return
        try:
            mounts = [
                line.split()[1]
                for line in Path("/proc/mounts").read_text(encoding="utf-8").splitlines()
                if len(line.split()) > 1 and line.split()[1].startswith(str(root))
            ]
        except OSError:  # pragma: no cover - /proc unavailable
            return
        # Deepest first, so a bind mount nested under another is released before its parent.
        for target in sorted(mounts, key=len, reverse=True):
            code, out = run_privileged(["umount", "-l", target], timeout=15)
            if code != 0:  # pragma: no cover
                log.warning(
                    "cgroup unmount failed",
                    extra={"event": "cgroup.unmount_failed", "path": target,
                           "output": (out or "").strip()[:200]},
                )

    # -- execution ----------------------------------------------------------
    def execute(
        self,
        workspace_id: str,
        argv: list[str],
        *,
        timeout_s: float | None = None,
        env: dict[str, str] | None = None,
        cwd: str = "/workspace",
        stdin: bytes | None = None,
        use_network: bool = True,
    ) -> ExecResult:
        workspace = self.get(workspace_id)
        if workspace.state is WorkspaceState.REMOVED:
            raise ConflictError("workspace has been removed", workspace=workspace_id)
        if not argv:
            raise ValidationError("empty command")
        if workspace.state in (WorkspaceState.DEFINED, WorkspaceState.STOPPED,
                               WorkspaceState.ERROR):
            workspace = self.start(workspace_id)

        handle = self.handle(workspace)
        if not handle.layout.project.exists():
            self._prepare(workspace)
            handle = self.handle(self.get(workspace_id))

        # S-12: `limits.disk_quota_mb` is enforced at every execution boundary (it is also
        # surfaced through status()).
        self._check_disk_quota(workspace, handle.layout)

        merged_env = dict(handle.profile_env)
        merged_env.update(env or {})

        spec = ExecSpec(
            argv=tuple(argv),
            cwd=cwd,
            env=merged_env,
            timeout_s=float(timeout_s or self.settings.limits.exec_timeout_s),
            stdin=stdin,
            max_output_bytes=self.settings.limits.max_output_bytes,
            memory_mb=workspace.memory_mb,
            pids_max=workspace.pids_max,
            cpu_quota=workspace.cpu_quota,
        )

        netns = workspace.netns if (use_network and self.settings.network.enabled) else None
        proxy_url = None
        if netns and self._proxy_url_for is not None and handle.net_plan is not None:
            proxy_url = self._proxy_url_for(handle.net_plan)

        self._set_state(self.get(workspace_id), WorkspaceState.RUNNING)
        try:
            result = self.runtime.execute(handle, spec, netns=netns)
        except Exception as exc:
            self._set_state(self.get(workspace_id), WorkspaceState.ERROR, error=str(exc))
            raise
        finally:
            current = self._get_or_none(workspace_id)
            if current is not None and current.state is WorkspaceState.RUNNING:
                self._set_state(current, WorkspaceState.READY)

        self._record_execution(workspace_id, result)
        return result

    def _record_execution(self, workspace_id: str, result: ExecResult) -> None:
        redactor = default_redactor()
        log_path = None
        try:
            from ..execution_runtime.runner import ExecutionArchive

            log_path = ExecutionArchive(self.settings.paths.logs / workspace_id).write(result)
        except Exception:  # pragma: no cover - archiving must not fail an execution
            pass
        self.db.execute(
            "INSERT OR REPLACE INTO executions(id, workspace_id, argv, started_at, duration_ms, "
            "exit_code, signal, timed_out, oom_killed, stdout_bytes, stderr_bytes, backend, "
            "log_path, error) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                result.exec_id,
                workspace_id,
                json.dumps(redactor.argv(result.argv)),
                result.started_at,
                result.duration_ms,
                result.exit_code,
                result.signal,
                int(result.timed_out),
                int(result.oom_killed),
                len(result.stdout),
                len(result.stderr),
                result.backend,
                log_path,
                result.error,
            ),
        )
        self.db.record_audit(
            "execution.complete",
            workspace=workspace_id,
            payload={
                "exec_id": result.exec_id,
                "argv": redactor.argv(result.argv)[:8],
                "exit_code": result.exit_code,
                "timed_out": result.timed_out,
                "oom_killed": result.oom_killed,
                "duration_ms": result.duration_ms,
                "backend": result.backend,
            },
            level="INFO" if result.ok else "WARNING",
        )

    def install_toolchain(self, workspace_id: str, toolchain_name: str,
                          *, profile: str | None = None) -> ExecResult:
        """Install one declared toolchain inside the workspace (pip/npm only)."""
        from ..orchestration.installer import build_install_command

        workspace = self.get(workspace_id)
        definition = self.profiles.load(profile or workspace.profile)
        toolchain = definition.toolchain(toolchain_name)
        if toolchain is None:
            raise NotFoundError(
                "toolchain not declared in profile", profile=definition.name,
                toolchain=toolchain_name,
            )
        command = build_install_command(toolchain)
        return self.execute(workspace_id, command, timeout_s=600)

    # -- snapshots ----------------------------------------------------------
    def snapshot(self, workspace_id: str, *, note: str | None = None) -> dict[str, Any]:
        workspace = self.get(workspace_id)
        layout = self.layout_for(workspace)
        if not layout.project.exists():
            raise NotFoundError("workspace has no project tree to snapshot", workspace=workspace_id)
        snapshot_id = new_id(PREFIX_SNAPSHOT)
        directory = resolve_under(self.settings.paths.snapshots, workspace.id)
        directory.mkdir(parents=True, exist_ok=True)
        archive = directory / f"{snapshot_id}.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            tar.add(layout.project, arcname="project")
        size = archive.stat().st_size
        self.db.execute(
            "INSERT INTO snapshots(id, workspace_id, created_at, size, path, note) "
            "VALUES (?,?,?,?,?,?)",
            (snapshot_id, workspace.id, _utcnow(), size, str(archive), note),
        )
        self._prune_snapshots(workspace.id)
        self.db.record_audit(
            "workspace.snapshot", workspace=workspace.id,
            payload={"snapshot": snapshot_id, "size": size, "note": note},
        )
        log_event(log, 20, "workspace.snapshot", "snapshot created",
                  workspace=workspace.id, snapshot=snapshot_id, size=size)
        return {"id": snapshot_id, "workspace": workspace.id, "path": str(archive),
                "size": size, "created_at": _utcnow()}

    def _prune_snapshots(self, workspace_id: str) -> None:
        keep = self.settings.storage.snapshots_per_workspace
        rows = self.db.query(
            "SELECT id, path FROM snapshots WHERE workspace_id = ? ORDER BY created_at DESC",
            (workspace_id,),
        )
        for row in rows[keep:]:
            try:
                Path(row["path"]).unlink(missing_ok=True)
            except OSError:  # pragma: no cover
                pass
            self.db.execute("DELETE FROM snapshots WHERE id = ?", (row["id"],))

    def restore(self, workspace_id: str, snapshot_id: str, *,
                into_new: bool = False) -> Workspace:
        """Restore a snapshot into the workspace's project tree (or a new workspace)."""
        row = self.db.query_one(
            "SELECT * FROM snapshots WHERE id = ? AND workspace_id = ?",
            (snapshot_id, workspace_id),
        )
        if row is None:
            raise NotFoundError("snapshot not found", snapshot=snapshot_id,
                                workspace=workspace_id)
        workspace = self.get(workspace_id)
        if into_new:
            spec = WorkspaceSpec(
                name=f"{workspace.name}-restored", profile=workspace.profile,
                memory_mb=workspace.memory_mb, cpu_quota=workspace.cpu_quota,
                pids_max=workspace.pids_max,
                description=f"restored from {snapshot_id}",
            )
            target = self.create(spec, start=False)
            layout = self.layout_for(target)
        else:
            target = workspace
            layout = self.layout_for(workspace)
        layout.project.mkdir(parents=True, exist_ok=True)
        import os as _os

        SandboxPreparer(layout).claim_project(_os.getuid(), _os.getgid())
        # The archive stores members under "project/"; extract into the workspace base so the tree
        # lands at <base>/project, and validate every member against the *base* directory.
        with tarfile.open(row["path"], "r:gz") as tar:
            self._safe_extract(tar, layout.base)
        SandboxPreparer(layout).finalise()
        self.db.record_audit("workspace.restore", workspace=target.id,
                             payload={"snapshot": snapshot_id, "into_new": into_new})
        return target

    @staticmethod
    def _safe_extract(tar: tarfile.TarFile, destination: Path) -> None:
        """Extract ``tar`` into ``destination``, member by member, with strict validation.

        Hard requirement: a crafted archive must not be able to write outside ``destination``.
        The historical implementation resolved each name with ``str.startswith`` (which passes for
        ``/dst-evil`` when ``destination`` is ``/dst``), silently skipped link *entries* yet still
        called ``extractall`` — which recreates those links — and so a symlink member plus a regular
        member whose path runs through it wrote outside the destination (report S-5).
        """
        import os
        import shutil

        destination = destination.resolve()
        for member in tar.getmembers():
            name = member.name
            if name.startswith("/") or "\0" in name:
                raise ValidationError("snapshot contains an unsafe path", member=name)
            # Resolve the final location with full symlink resolution and require real
            # containment (a proper path-boundary check, not a string prefix).
            target = (destination / name).resolve()
            if target != destination and destination not in target.parents:
                raise ValidationError("snapshot contains an unsafe path", member=name)
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            if not member.isfile():
                # Symlinks, hardlinks, devices, fifos: never materialise them.  Creating the
                # link is exactly the primitive used for the escape, and no legitimate workspace
                # snapshot contains them.
                raise ValidationError(
                    "snapshot contains an unsupported entry type", member=name,
                    entry_type=member.type.decode("ascii", "replace"),
                )
            source = tar.extractfile(member)
            if source is None:  # pragma: no cover - defensive
                raise ValidationError("snapshot entry is unreadable", member=name)
            target.parent.mkdir(parents=True, exist_ok=True)
            with open(target, "wb") as out:
                shutil.copyfileobj(source, out)
            # Apply permissions but strip setuid/setgid/sticky bits.
            os.chmod(target, member.mode & 0o777)
        return destination

    def list_snapshots(self, workspace_id: str) -> list[dict[str, Any]]:
        return self.db.query(
            "SELECT id, created_at, size, path, note FROM snapshots "
            "WHERE workspace_id = ? ORDER BY created_at DESC",
            (workspace_id,),
        )

    # -- observation --------------------------------------------------------
    def _check_disk_quota(self, workspace: Workspace, layout: Any) -> None:
        """Enforce ``limits.disk_quota_mb`` on the project tree (report S-12)."""
        quota_mb = int(getattr(self.settings.limits, "disk_quota_mb", 0) or 0)
        if quota_mb <= 0:
            return
        used = dir_size(layout.project) if layout.project.exists() else 0
        if used > quota_mb * 1024 * 1024:
            raise ResourceExhaustedError(
                "workspace project tree exceeds the configured disk quota",
                workspace=workspace.id,
                used_mb=used // (1024 * 1024),
                quota_mb=quota_mb,
            )

    def status(self, workspace_id: str) -> dict[str, Any]:
        workspace = self.get(workspace_id)
        layout = self.layout_for(workspace)
        stats = self.cgroups.stats(workspace.id)
        executions = self.db.query(
            "SELECT COUNT(*) AS n, SUM(CASE WHEN exit_code = 0 THEN 1 ELSE 0 END) AS ok "
            "FROM executions WHERE workspace_id = ?",
            (workspace.id,),
        )
        return {
            "workspace": workspace.as_dict(),
            "runtime": {
                "backend": self.backend_name(),
                "rootfs": layout.root.exists(),
                "project": layout.project.exists(),
                "project_bytes": dir_size(layout.project) if layout.project.exists() else 0,
                "cgroup": self.cgroups.exists(workspace.id),
                "memory_bytes": stats.memory_current,
                "memory_peak_bytes": stats.memory_peak,
                "oom_kills": stats.oom_kills,
                "processes": stats.pids_current,
                "network_namespace": workspace.netns,
                "disk_quota_mb": int(getattr(self.settings.limits, "disk_quota_mb", 0) or 0),
            },
            "executions": {
                "total": int(executions[0]["n"] or 0) if executions else 0,
                "succeeded": int(executions[0]["ok"] or 0) if executions else 0,
            },
        }

    def logs(self, workspace_id: str, *, limit: int = 20) -> list[dict[str, Any]]:
        self.get(workspace_id)
        return self.db.query(
            "SELECT id, argv, started_at, duration_ms, exit_code, timed_out, oom_killed, "
            "stdout_bytes, stderr_bytes, backend, log_path, error FROM executions "
            "WHERE workspace_id = ? ORDER BY started_at DESC LIMIT ?",
            (workspace_id, max(1, min(limit, 200))),
        )

    def history(self, *, limit: int = 50, workspace_id: str | None = None) -> list[dict[str, Any]]:
        if workspace_id:
            return self.logs(workspace_id, limit=limit)
        return self.db.query(
            "SELECT * FROM executions ORDER BY started_at DESC LIMIT ?",
            (max(1, min(limit, 500)),),
        )

    # -- housekeeping -------------------------------------------------------
    def garbage_collect(self) -> dict[str, Any]:
        """Reconcile derived state against the database; remove orphans.

        Removes: cgroups/netns/rootfs of workspaces that no longer exist or are ``removed``,
        execution log files beyond retention, and (optionally) prunes the audit table.
        """
        report: dict[str, Any] = {"cgroups_removed": [], "netns_removed": [], "rootfs_removed": [],
                                  "logs_pruned": 0, "audit_pruned": 0}
        known = {ws.id: ws for ws in self.list(include_removed=True)}
        for cg_id in self.cgroups.list_managed():
            workspace = known.get(cg_id)
            if workspace is None or workspace.state is WorkspaceState.REMOVED:
                self.cgroups.destroy(cg_id)
                report["cgroups_removed"].append(cg_id)
        for ns_id in self.networks.list_managed():
            workspace = known.get(ns_id)
            if workspace is None or workspace.state is WorkspaceState.REMOVED:
                self.networks.teardown(ns_id)
                report["netns_removed"].append(ns_id)
        for entry in self.settings.paths.workspaces.glob("*"):
            if not entry.is_dir():
                continue
            workspace = known.get(entry.name)
            if (workspace is None or workspace.state is WorkspaceState.REMOVED) and (
                entry / "root"
            ).exists():
                SandboxPreparer(Layout.for_workspace(entry, entry)).teardown(
                    keep_project=False, keep_logs=False
                )
                shutil.rmtree(entry, ignore_errors=True)
                report["rootfs_removed"].append(entry.name)
        report["audit_pruned"] = self.db.prune_audit()
        return report


class _ProfileScopedAllowlist:
    """Adapter so a `PolicyEngine` for one workspace uses that profile's list."""

    def __init__(self, base: Allowlist, profile: str | None) -> None:
        self.base = base
        self.profile = profile

    @property
    def global_allow(self) -> tuple[str, ...]:
        return self.base.effective(self.profile)

    @property
    def profiles(self) -> dict[str, tuple[str, ...]]:
        return self.base.profiles

    def effective(self, profile: str | None = None) -> tuple[str, ...]:
        return self.base.effective(self.profile or profile)

    def describe(self) -> dict[str, Any]:
        payload = self.base.describe()
        payload["scoped_to_profile"] = self.profile
        return payload


__all__ = ["WorkspaceManager", "WorkspaceHandle"]
