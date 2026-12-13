"""Workspace domain model and state machine.

A workspace is a *named, isolated, persistent place to work*.  Its state transitions are explicit and
validated, so the API and CLI cannot put the system into an inconsistent state.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Any, Mapping


class WorkspaceState(str, Enum):
    """Lifecycle states.  ``REMOVED`` is terminal."""

    DEFINED = "defined"     # recorded, filesystem not yet materialised
    READY = "ready"         # filesystem + cgroup + netns prepared, no process running
    RUNNING = "running"     # an execution is currently in flight
    STOPPED = "stopped"     # prepared but explicitly stopped
    ERROR = "error"         # last operation failed; `last_error` explains
    REMOVED = "removed"     # terminal; project data deleted unless preserved

    def __str__(self) -> str:  # pragma: no cover
        return self.value


#: Allowed transitions.  Anything else raises `ConflictError`.
TRANSITIONS: dict[WorkspaceState, frozenset[WorkspaceState]] = {
    WorkspaceState.DEFINED: frozenset({WorkspaceState.READY, WorkspaceState.ERROR,
                                       WorkspaceState.REMOVED}),
    WorkspaceState.READY: frozenset({WorkspaceState.RUNNING, WorkspaceState.STOPPED,
                                     WorkspaceState.ERROR, WorkspaceState.REMOVED}),
    WorkspaceState.RUNNING: frozenset({WorkspaceState.READY, WorkspaceState.STOPPED,
                                       WorkspaceState.ERROR, WorkspaceState.REMOVED}),
    WorkspaceState.STOPPED: frozenset({WorkspaceState.READY, WorkspaceState.ERROR,
                                       WorkspaceState.REMOVED}),
    WorkspaceState.ERROR: frozenset({WorkspaceState.READY, WorkspaceState.STOPPED,
                                     WorkspaceState.REMOVED}),
    WorkspaceState.REMOVED: frozenset(),
}


def can_transition(current: WorkspaceState, target: WorkspaceState) -> bool:
    return target in TRANSITIONS.get(current, frozenset())


@dataclass(frozen=True, slots=True)
class Workspace:
    """Immutable snapshot of a workspace's control-plane record."""

    id: str
    name: str
    profile: str
    state: WorkspaceState
    created_at: str
    updated_at: str
    memory_mb: int
    pids_max: int
    cpu_quota: float
    net_index: int | None = None
    netns: str | None = None
    allow_git_credentials: bool = False
    description: str | None = None
    labels: dict[str, str] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)
    last_error: str | None = None

    # -- persistence --------------------------------------------------------
    def to_row(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "profile": self.profile,
            "state": self.state.value,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "memory_mb": int(self.memory_mb),
            "pids_max": int(self.pids_max),
            "cpu_quota": float(self.cpu_quota),
            "net_index": self.net_index,
            "netns": self.netns,
            "allow_git_credentials": int(self.allow_git_credentials),
            "description": self.description,
            "labels": json.dumps(self.labels, sort_keys=True),
            "metadata": json.dumps(self.metadata, default=str, sort_keys=True),
            "last_error": self.last_error,
        }

    @staticmethod
    def from_row(row: Mapping[str, Any]) -> "Workspace":
        def _load(value: Any) -> Any:
            if isinstance(value, (dict, list)):
                return value
            if not value:
                return {}
            try:
                return json.loads(value)
            except (json.JSONDecodeError, TypeError):
                return {}

        return Workspace(
            id=str(row["id"]),
            name=str(row["name"]),
            profile=str(row["profile"]),
            state=WorkspaceState(str(row["state"])),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
            memory_mb=int(row["memory_mb"]),
            pids_max=int(row["pids_max"]),
            cpu_quota=float(row["cpu_quota"]),
            net_index=row.get("net_index"),
            netns=row.get("netns"),
            allow_git_credentials=bool(row.get("allow_git_credentials", 0)),
            description=row.get("description"),
            labels=_load(row.get("labels")) or {},
            metadata=_load(row.get("metadata")) or {},
            last_error=row.get("last_error"),
        )

    # -- transitions --------------------------------------------------------
    def transition(self, target: WorkspaceState, *, error: str | None = None,
                   timestamp: str | None = None) -> "Workspace":
        from ..core.errors import ConflictError

        if self.state is target:
            # Idempotent: re-entering the current state only updates timestamps/error.
            return replace(
                self,
                updated_at=timestamp or self.updated_at,
                last_error=error if error else self.last_error,
            )
        if not can_transition(self.state, target):
            raise ConflictError(
                f"illegal workspace transition {self.state.value} -> {target.value}",
                workspace=self.id,
            )
        return replace(
            self,
            state=target,
            updated_at=timestamp or self.updated_at,
            last_error=error if target is WorkspaceState.ERROR else self.last_error,
        )

    # -- presentation -------------------------------------------------------
    def as_dict(self, *, include_metadata: bool = True) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "id": self.id,
            "name": self.name,
            "profile": self.profile,
            "state": self.state.value,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "limits": {
                "memory_mb": self.memory_mb,
                "pids_max": self.pids_max,
                "cpu_quota": self.cpu_quota,
            },
            "network": {"index": self.net_index, "netns": self.netns},
            "allow_git_credentials": self.allow_git_credentials,
            "description": self.description,
            "labels": dict(self.labels),
            "last_error": self.last_error,
        }
        if include_metadata:
            payload["metadata"] = dict(self.metadata)
        return payload


@dataclass(frozen=True, slots=True)
class WorkspaceSpec:
    """Inputs for creating a workspace."""

    name: str
    profile: str = "base"
    memory_mb: int | None = None
    cpu_quota: float | None = None
    pids_max: int | None = None
    description: str | None = None
    labels: Mapping[str, str] = field(default_factory=dict)
    allow_git_credentials: bool = False
    network: bool = True

    def validate(self) -> None:
        from ..core.errors import ValidationError

        if not self.name or len(self.name) > 64:
            raise ValidationError("workspace name must be 1..64 characters")
        if not all(ch.isalnum() or ch in "-_." for ch in self.name):
            raise ValidationError(
                "workspace name may only contain letters, digits, '-', '_' and '.'"
            )
        if self.memory_mb is not None and self.memory_mb < 128:
            raise ValidationError("memory_mb must be >= 128")
        if self.cpu_quota is not None and not 0.05 <= self.cpu_quota <= 16:
            raise ValidationError("cpu_quota must be between 0.05 and 16")
        if self.pids_max is not None and self.pids_max < 16:
            raise ValidationError("pids_max must be >= 16")
        for key in self.labels:
            if not key or len(key) > 64:
                raise ValidationError("label keys must be 1..64 characters")


@dataclass(frozen=True, slots=True)
class WorkspaceRuntimeView:
    """Runtime facts about a workspace, gathered at read time (never persisted)."""

    workspace_id: str
    has_rootfs: bool
    has_project: bool
    project_bytes: int
    netns_exists: bool
    cgroup_exists: bool
    cgroup_memory_bytes: int
    cgroup_peak_bytes: int
    cgroup_oom_kills: int
    cgroup_pids: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "workspace": self.workspace_id,
            "rootfs": self.has_rootfs,
            "project": self.has_project,
            "project_bytes": self.project_bytes,
            "network_namespace": self.netns_exists,
            "cgroup": self.cgroup_exists,
            "memory_bytes": self.cgroup_memory_bytes,
            "memory_peak_bytes": self.cgroup_peak_bytes,
            "oom_kills": self.cgroup_oom_kills,
            "processes": self.cgroup_pids,
        }


__all__ = [
    "Workspace",
    "WorkspaceSpec",
    "WorkspaceState",
    "WorkspaceRuntimeView",
    "TRANSITIONS",
    "can_transition",
]
