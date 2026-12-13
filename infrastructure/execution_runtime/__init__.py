"""Execution plane: isolation backends, cgroup limits, scrubbed environments, supervised execution."""

from .backend import (
    Capabilities,
    ExecResult,
    ExecSpec,
    Runtime,
    describe_backends,
    register,
    registered,
    select,
)
from .cgroups import CgroupLimits, CgroupManager, CgroupStats
from .env import build_sandbox_env, env_diff_keys, is_forbidden
from .local_backend import LocalBackend
from .namespace_backend import Layout, NamespaceBackend, SandboxPreparer
from .runner import ExecutionArchive, run_sandboxed

__all__ = [
    "Capabilities",
    "ExecResult",
    "ExecSpec",
    "Runtime",
    "describe_backends",
    "register",
    "registered",
    "select",
    "CgroupLimits",
    "CgroupManager",
    "CgroupStats",
    "build_sandbox_env",
    "env_diff_keys",
    "is_forbidden",
    "LocalBackend",
    "Layout",
    "NamespaceBackend",
    "SandboxPreparer",
    "ExecutionArchive",
    "run_sandboxed",
]
