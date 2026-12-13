"""Environment profiles: declarative toolchain manifests.

A profile describes *what a workspace needs*, not what this host happens to have.  Availability is
probed, and the result is reported honestly: a toolchain whose mirror is unreachable is marked
``unavailable`` with the endpoint that is missing, never silently skipped.

Layout::

    environments/<name>/profile.toml
    environments/<name>/README.md        (optional)
    environments/<name>/smoke/*.py|sh    (optional smoke tests)

Toolchain sources
-----------------
``system``          already on PATH (verified in the audit)
``pip``             installable from PyPI (reachable)
``npm``             installable from the npm registry (reachable)
``apt``             requires the Debian mirror (blocked here → reported unavailable)
``github-release``  requires a release host (blocked here → reported unavailable)
``unsupported``     declared for documentation; never installed automatically
"""

from __future__ import annotations

import shutil
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from ..core.environment import endpoint_reachable, have_command
from ..core.errors import NotFoundError, ValidationError
from ..core.logging import get_logger

log = get_logger("orchestration.profiles")

SOURCE_KINDS = {"system", "pip", "npm", "apt", "github-release", "unsupported", "script"}


@dataclass(frozen=True, slots=True)
class Toolchain:
    """One declared toolchain."""

    name: str
    source: str
    binary: str | None = None
    verify: str | None = None
    required_endpoints: tuple[str, ...] = ()
    packages: tuple[str, ...] = ()
    version: str | None = None
    optional: bool = False
    note: str | None = None

    def availability(self) -> tuple[bool, str]:
        """Probe: is this toolchain usable right now?"""
        if self.source == "system":
            if self.binary and not have_command(self.binary):
                return False, f"required binary {self.binary!r} not found on PATH"
            return True, "present on PATH"
        if self.source == "unsupported":
            return False, self.note or "declared as unsupported in this environment"
        missing = [h for h in self.required_endpoints if not endpoint_reachable(h)]
        if missing:
            return False, (
                f"required endpoint(s) unreachable: {', '.join(missing)} "
                "(see reports/network-audit.md)"
            )
        if self.source in {"pip", "npm"}:
            # "Installable" — the registry is reachable, the package is not yet installed.
            return True, f"installable from {self.source} (registry reachable)"
        if self.source == "apt":
            return False, (
                "apt mirror is not reachable in this environment "
                "(reports/environment-audit.md DL-1)"
            )
        if self.source == "github-release":
            # A reachable release host is necessary but not sufficient: the binary must either be
            # present already, or be fetchable.  Never report "available" for a toolchain whose
            # binary is absent — that is how a declaration turns into a lie.
            if self.binary and have_command(self.binary):
                return True, "binary present"
            return False, (
                f"binary {self.binary!r} not installed and no automatic bootstrap for this source "
                "in this environment"
            )
        if self.source == "script":
            return True, "installed by profile script"
        return True, "declared"

    def as_dict(self) -> dict[str, Any]:
        available, reason = self.availability()
        return {
            "name": self.name,
            "source": self.source,
            "available": available,
            "reason": reason,
            "binary": self.binary,
            "verify": self.verify,
            "required_endpoints": list(self.required_endpoints),
            "packages": list(self.packages),
            "version": self.version,
            "optional": self.optional,
            "note": self.note,
        }


@dataclass(frozen=True, slots=True)
class Profile:
    """A named environment definition."""

    name: str
    description: str
    base: str | None
    directory: Path
    toolchains: tuple[Toolchain, ...] = ()
    env: Mapping[str, str] = field(default_factory=dict)
    egress_profile: str | None = None
    smoke_tests: tuple[Path, ...] = ()

    # -- queries ------------------------------------------------------------
    def toolchain(self, name: str) -> Toolchain | None:
        for item in self.toolchains:
            if item.name == name:
                return item
        return None

    def availability(self) -> dict[str, Any]:
        results = [t.as_dict() for t in self.toolchains]
        required = [r for r in results if not r["optional"]]
        available_required = [r for r in required if r["available"]]
        return {
            "profile": self.name,
            "description": self.description,
            "usable": len(available_required) == len(required),
            "toolchains": results,
            "missing_required": [r["name"] for r in required if not r["available"]],
        }

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "base": self.base,
            "egress_profile": self.egress_profile or self.name,
            "directory": str(self.directory),
            "toolchains": [t.as_dict() for t in self.toolchains],
            "env": dict(self.env),
            "smoke_tests": [p.name for p in self.smoke_tests],
        }


class ProfileRegistry:
    """Loads and validates profiles from ``environments/``."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self._cache: dict[str, Profile] = {}

    def directory(self, name: str) -> Path:
        if not name or "/" in name or ".." in name:
            raise ValidationError(f"invalid profile name: {name!r}")
        return self.root / name

    def load(self, name: str, *, refresh: bool = False) -> Profile:
        if not refresh and name in self._cache:
            return self._cache[name]
        directory = self.directory(name)
        manifest = directory / "profile.toml"
        if not manifest.exists():
            available = ", ".join(self.list_names()) or "none"
            raise NotFoundError(
                f"unknown environment profile {name!r}",
                available=available,
                looked_for=str(manifest),
            )
        try:
            with manifest.open("rb") as handle:
                raw = tomllib.load(handle)
        except (OSError, tomllib.TOMLDecodeError) as exc:
            raise ValidationError(f"cannot parse {manifest}: {exc}") from exc

        section = raw.get("profile", {})
        profile = Profile(
            name=str(section.get("name", name)),
            description=str(section.get("description", "")),
            base=section.get("base"),
            directory=directory,
            toolchains=tuple(_parse_toolchain(n, v) for n, v in raw.get("toolchains", {}).items()),
            env={str(k): str(v) for k, v in (raw.get("env") or {}).items()},
            egress_profile=section.get("egress_profile"),
            smoke_tests=tuple(sorted((directory / "smoke").glob("*")))
            if (directory / "smoke").is_dir() else (),
        )
        self._cache[name] = profile
        return profile

    def list_names(self) -> list[str]:
        if not self.root.is_dir():
            return []
        return sorted(
            entry.name for entry in self.root.iterdir()
            if entry.is_dir() and (entry / "profile.toml").is_file()
        )

    def list_all(self) -> list[Profile]:
        out = []
        for name in self.list_names():
            try:
                out.append(self.load(name))
            except (NotFoundError, ValidationError) as exc:  # pragma: no cover
                log.warning(
                    "skipping invalid profile",
                    extra={"event": "profile.invalid", "profile": name, "error": str(exc)},
                )
        return out

    def resolve_chain(self, name: str) -> list[Profile]:
        """Profile plus its bases, most-specific first."""
        chain: list[Profile] = []
        seen: set[str] = set()
        current: str | None = name
        while current and current not in seen:
            seen.add(current)
            profile = self.load(current)
            chain.append(profile)
            current = profile.base
        return chain

    def validate_all(self) -> list[str]:
        """Structural validation across all profiles; returns problems (empty means OK)."""
        problems: list[str] = []
        for name in self.list_names():
            profile = self.load(name)
            if profile.base and profile.base not in self.list_names():
                problems.append(f"{name}: base profile {profile.base!r} does not exist")
            for toolchain in profile.toolchains:
                if toolchain.source not in SOURCE_KINDS:
                    problems.append(f"{name}.{toolchain.name}: unknown source {toolchain.source!r}")
                if toolchain.source in {"system", "github-release"} and not toolchain.binary:
                    problems.append(f"{name}.{toolchain.name}: binary is required for {toolchain.source}")
                if toolchain.source in {"pip", "npm"} and not toolchain.packages:
                    problems.append(f"{name}.{toolchain.name}: packages are required for {toolchain.source}")
        return problems

    def merged_env(self, name: str) -> dict[str, str]:
        """Environment variables contributed by the profile and its bases (child wins)."""
        merged: dict[str, str] = {}
        for profile in reversed(self.resolve_chain(name)):
            merged.update({k: str(v) for k, v in profile.env.items()})
        return merged


def _parse_toolchain(name: str, raw: Mapping[str, Any]) -> Toolchain:
    if not isinstance(raw, dict):
        raise ValidationError(f"toolchains.{name} must be a table")
    return Toolchain(
        name=name,
        source=str(raw.get("source", "unsupported")),
        binary=raw.get("binary"),
        verify=raw.get("verify"),
        required_endpoints=tuple(str(h) for h in (raw.get("required_endpoints") or [])),
        packages=tuple(str(p) for p in (raw.get("packages") or [])),
        version=raw.get("version"),
        optional=bool(raw.get("optional", False)),
        note=raw.get("note"),
    )


__all__ = ["Profile", "ProfileRegistry", "Toolchain", "SOURCE_KINDS"]
