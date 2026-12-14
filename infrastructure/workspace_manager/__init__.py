"""Workspace manager: lifecycle, isolation wiring and persistence."""

from .manager import WorkspaceHandle, WorkspaceManager
from .models import (
    TRANSITIONS,
    Workspace,
    WorkspaceRuntimeView,
    WorkspaceSpec,
    WorkspaceState,
    can_transition,
)

__all__ = [
    "WorkspaceManager",
    "WorkspaceHandle",
    "Workspace",
    "WorkspaceSpec",
    "WorkspaceState",
    "WorkspaceRuntimeView",
    "TRANSITIONS",
    "can_transition",
]
