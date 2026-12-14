"""Path containment helpers.

All mutating operations must resolve a path and prove it lies inside the state root *after* symlink
resolution.  This module is the only place allowed to compute such paths.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from .errors import PermissionDeniedError

#: Characters that cannot appear in a single user-supplied path segment.
_UNSAFE_SEGMENT = re.compile(r"(^\.\.?$)|[/\\\x00]|(^~)")


def repo_root() -> Path:
    """Repository root (the directory containing ``infrastructure/``)."""
    env = os.environ.get("SELF_ROOT")
    if env:
        return Path(env).expanduser().resolve()
    return Path(__file__).resolve().parents[2]


def state_root() -> Path:
    """Mutable state root, ``<repo>/var`` unless overridden."""
    env = os.environ.get("SELF_STATE_DIR")
    if env:
        return Path(env).expanduser().resolve()
    return repo_root() / "var"


def resolve_under(root: Path, *segments: str, must_exist: bool = False) -> Path:
    """Join ``segments`` onto ``root`` and guarantee the result stays inside ``root``.

    Symlinks are resolved for the *parent* even when the leaf does not exist yet, so a symlinked
    directory cannot be used to escape.
    """
    root = root.resolve()
    for segment in segments:
        if not isinstance(segment, str) or _UNSAFE_SEGMENT.search(segment) or not segment.strip():
            raise PermissionDeniedError(
                "unsafe path segment rejected", segment=repr(segment), root=str(root)
            )
    candidate = root.joinpath(*segments)
    # Resolve as far as the path exists, then re-append the missing tail.
    probe = candidate
    tail: list[str] = []
    while not probe.exists() and probe != probe.parent:
        tail.append(probe.name)
        probe = probe.parent
    resolved = probe.resolve()
    for part in reversed(tail):
        resolved = resolved / part
    try:
        resolved.relative_to(root)
    except ValueError as exc:  # pragma: no cover - depends on filesystem state
        raise PermissionDeniedError(
            "path escapes the state root", path=str(candidate), root=str(root)
        ) from exc
    if must_exist and not candidate.exists():
        from .errors import NotFoundError

        raise NotFoundError("path does not exist", path=str(candidate))
    return candidate


def workspace_dir(workspace_id: str) -> Path:
    return resolve_under(state_root(), "workspaces", workspace_id)


def ensure_dir(path: Path, *, mode: int = 0o750) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, mode)
    except PermissionError:  # pragma: no cover - unusual filesystems
        pass
    return path


def human_size(num_bytes: int) -> str:
    units = ("B", "KiB", "MiB", "GiB", "TiB")
    value = float(num_bytes)
    for unit in units:
        if value < 1024 or unit == units[-1]:
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024
    return f"{num_bytes} B"


def dir_size(path: Path, *, limit_files: int = 200_000) -> int:
    """Total size in bytes of a directory tree (bounded to stay cheap)."""
    total = 0
    seen = 0
    for root, _dirs, files in os.walk(path, followlinks=False):
        for name in files:
            seen += 1
            if seen > limit_files:
                return total
            try:
                total += os.lstat(os.path.join(root, name)).st_size
            except OSError:
                continue
    return total
