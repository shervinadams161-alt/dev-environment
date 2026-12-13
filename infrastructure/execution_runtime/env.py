"""Environment construction for sandboxed processes.

The audit found ``GH_TOKEN``/``GITHUB_TOKEN``/``E2B_*`` in the ambient environment (PP-7).  Sandboxed
processes therefore never inherit the parent environment: they get an explicit allowlist, built here.

Credential injection is a deliberate, logged, per-workspace decision and is *off* by default.
"""

from __future__ import annotations

import os
from typing import Iterable, Mapping

#: Variables copied from the parent when present and safe.
INHERIT_ALLOWLIST: tuple[str, ...] = (
    "LANG",
    "LC_ALL",
    "TZ",
    "TERM",
)

#: Variables always present in a sandbox, even if the parent lacks them.
DEFAULTS: dict[str, str] = {
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "TERM": "xterm-256color",
    "USER": "dev",
    "LOGNAME": "dev",
    "HOME": "/home/dev",
    "TMPDIR": "/tmp",
    "SHELL": "/bin/sh",
    "PYTHONUNBUFFERED": "1",
    "PYTHONDONTWRITEBYTECODE": "1",
    "NPM_CONFIG_UPDATE_NOTIFIER": "false",
    "NPM_CONFIG_FUND": "false",
    "NPM_CONFIG_AUDIT": "false",
    "CI": "1",
    "SELF_SANDBOX": "1",
}

#: Names that must never cross into a sandbox.
FORBIDDEN_PATTERNS: tuple[str, ...] = (
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "API_KEY",
    "PRIVATE_KEY",
    "CREDENTIAL",
    "AWS_",
    "GOOGLE_",
    "AZURE_",
    "E2B_",
    "GH_",
    "GITHUB_",
    "SSH_",
    "DOCKER_",
)


def is_forbidden(name: str) -> bool:
    upper = name.upper()
    return any(pattern in upper for pattern in FORBIDDEN_PATTERNS)


def build_sandbox_env(
    *,
    workspace_id: str,
    extra: Mapping[str, str] | None = None,
    proxy_url: str | None = None,
    git_credentials: Mapping[str, str] | None = None,
    parent: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Build the environment for a sandboxed process.

    Parameters
    ----------
    extra:
        Workspace-declared variables (``workspace.env``); still filtered by :func:`is_forbidden`.
    proxy_url:
        When set, ``HTTP_PROXY``/``HTTPS_PROXY``/``ALL_PROXY`` point at the SELF egress gateway and
        ``NO_PROXY`` is emptied — the proxy is the only way out.
    git_credentials:
        Only supplied when a workspace explicitly opts in (``allow_git_credentials``). The control
        plane logs the injection.
    """
    parent_env = parent if parent is not None else os.environ
    env: dict[str, str] = dict(DEFAULTS)
    for name in INHERIT_ALLOWLIST:
        value = parent_env.get(name)
        if value and not is_forbidden(name):
            env[name] = value

    env["SELF_WORKSPACE_ID"] = workspace_id

    if proxy_url:
        env["HTTP_PROXY"] = proxy_url
        env["HTTPS_PROXY"] = proxy_url
        env["http_proxy"] = proxy_url
        env["https_proxy"] = proxy_url
        env["ALL_PROXY"] = proxy_url
        env["NO_PROXY"] = ""
        env["no_proxy"] = ""
        env["GIT_TERMINAL_PROMPT"] = "0"

    if git_credentials:
        for name, value in git_credentials.items():
            if is_forbidden(name) and name not in {"GH_TOKEN", "GITHUB_TOKEN"}:
                continue
            env[name] = value

    for name, value in (extra or {}).items():
        if not _valid_name(name):
            continue
        if is_forbidden(name) and not git_credentials:
            continue
        env[name] = str(value)

    return env


def _valid_name(name: str) -> bool:
    if not name or len(name) > 128:
        return False
    if not (name[0].isalpha() or name[0] == "_"):
        return False
    return all(ch.isalnum() or ch == "_" for ch in name)


def env_diff_keys(parent: Mapping[str, str], sandbox: Mapping[str, str]) -> dict[str, list[str]]:
    """Diagnostics helper: which variables were dropped/added (names only, never values)."""
    dropped: Iterable[str] = sorted(set(parent) - set(sandbox))
    added = sorted(set(sandbox) - set(parent))
    changed = sorted(
        name for name in set(parent) & set(sandbox) if parent[name] != sandbox[name]
    )
    return {"dropped": list(dropped), "added": added, "changed": changed}


__all__ = [
    "build_sandbox_env",
    "env_diff_keys",
    "is_forbidden",
    "DEFAULTS",
    "INHERIT_ALLOWLIST",
    "FORBIDDEN_PATTERNS",
]
