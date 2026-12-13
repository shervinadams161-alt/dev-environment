"""Typed configuration.

Configuration is *data*: one dataclass tree, loaded from ``configs/self.toml`` with ``SELF_*``
environment overrides, validated once at startup.  No other module reads the environment.
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field, fields, replace
from pathlib import Path
from typing import Any, Mapping

from .errors import ConfigError
from .paths import repo_root, state_root

ENV_PREFIX = "SELF_"


def _get(raw: Mapping[str, Any], path: str, default: Any) -> Any:
    node: Any = raw
    for part in path.split("."):
        if not isinstance(node, Mapping) or part not in node:
            return default
        node = node[part]
    return node


def _env(name: str) -> str | None:
    return os.environ.get(ENV_PREFIX + name)


def _env_bool(name: str, default: bool) -> bool:
    raw = _env(name)
    if raw is None:
        return default
    lowered = raw.strip().lower()
    if lowered in {"1", "true", "yes", "on"}:
        return True
    if lowered in {"0", "false", "no", "off"}:
        return False
    raise ConfigError(f"invalid boolean for {ENV_PREFIX}{name}: {raw!r}")


def _env_int(name: str, default: int) -> int:
    raw = _env(name)
    if raw is None:
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ConfigError(f"invalid integer for {ENV_PREFIX}{name}: {raw!r}") from exc


def _env_list(name: str, default: tuple[str, ...]) -> tuple[str, ...]:
    raw = _env(name)
    if raw is None:
        return default
    return tuple(part.strip() for part in raw.split(",") if part.strip())


@dataclass(frozen=True, slots=True)
class PathsConfig:
    state_dir: Path
    config_dir: Path
    workspaces: Path
    images: Path
    artifacts: Path
    snapshots: Path
    logs: Path
    run: Path
    state_db: Path
    env_dir: Path

    @staticmethod
    def build(root: Path, state: Path) -> "PathsConfig":
        return PathsConfig(
            state_dir=state,
            config_dir=root / "configs",
            workspaces=state / "workspaces",
            images=state / "images",
            artifacts=state / "artifacts",
            snapshots=state / "snapshots",
            logs=state / "logs",
            run=state / "run",
            state_db=state / "state" / "self.db",
            env_dir=state / "images" / "environments",
        )


@dataclass(frozen=True, slots=True)
class LimitsConfig:
    """Default resource envelope for a workspace."""

    memory_mb: int = 768
    cpu_quota: float = 1.0
    pids_max: int = 256
    exec_timeout_s: int = 120
    max_output_bytes: int = 1_048_576
    disk_quota_mb: int = 2048
    max_concurrent: int = 1
    tmpfs_mb: int = 64

    def validate(self) -> None:
        if self.memory_mb < 128:
            raise ConfigError("limits.memory_mb must be >= 128")
        if not 0.05 <= self.cpu_quota <= 16:
            raise ConfigError("limits.cpu_quota must be between 0.05 and 16")
        if self.pids_max < 16:
            raise ConfigError("limits.pids_max must be >= 16")
        if self.exec_timeout_s < 1:
            raise ConfigError("limits.exec_timeout_s must be >= 1")
        if self.max_output_bytes < 4096:
            raise ConfigError("limits.max_output_bytes must be >= 4096")
        if self.max_concurrent < 1:
            raise ConfigError("limits.max_concurrent must be >= 1")


@dataclass(frozen=True, slots=True)
class ApiConfig:
    bind: str = "127.0.0.1"
    port: int = 8420
    token: str | None = None
    max_body_bytes: int = 262_144

    def validate(self) -> None:
        if not 1 <= self.port <= 65535:
            raise ConfigError("api.port out of range")
        loopback = self.bind in {"127.0.0.1", "::1", "localhost"}
        if not loopback and not self.token:
            raise ConfigError(
                "api.token is required when api.bind is not loopback "
                f"(bind={self.bind!r}); refuse to expose an unauthenticated control plane"
            )


@dataclass(frozen=True, slots=True)
class NetworkConfig:
    enabled: bool = True
    proxy_port: int = 8888
    dns_port: int = 5353
    allow_private_targets: bool = False
    allow_all: bool = False
    subnet_base: str = "10.77.0.0/16"
    max_connections_per_workspace: int = 64
    connect_timeout_s: float = 10.0
    idle_timeout_s: float = 60.0
    allowlist_file: Path | None = None

    def validate(self) -> None:
        if not 1024 <= self.proxy_port <= 65535:
            raise ConfigError("network.proxy_port must be >= 1024")
        if self.allow_private_targets and not self.allow_all:
            # Allowing private targets without a wider switch is almost always a mistake.
            raise ConfigError("network.allow_private_targets requires network.allow_all=true")


@dataclass(frozen=True, slots=True)
class RuntimeConfig:
    backend: str = "auto"  # auto | namespace | local
    allow_unsafe_local: bool = False
    require_root: bool = True
    workspace_uid: int = 1000
    workspace_gid: int = 1000
    landlock: bool = True
    seccomp: bool = False
    keep_stopped_rootfs: bool = False

    def validate(self) -> None:
        if self.backend not in {"auto", "namespace", "local"}:
            raise ConfigError(f"runtime.backend must be auto|namespace|local, got {self.backend!r}")
        if self.backend == "local" and not self.allow_unsafe_local:
            raise ConfigError("runtime.backend=local requires runtime.allow_unsafe_local=true")
        if self.workspace_uid < 1:
            raise ConfigError("runtime.workspace_uid must be >= 1 (never run workspaces as root)")


@dataclass(frozen=True, slots=True)
class ObservabilityConfig:
    log_level: str = "INFO"
    log_json: bool = True
    metrics_enabled: bool = True
    audit_enabled: bool = True
    log_max_bytes: int = 8 * 1024 * 1024
    log_backups: int = 5

    def validate(self) -> None:
        if self.log_level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ConfigError(f"invalid log level: {self.log_level!r}")
        if self.log_max_bytes < 65_536:
            raise ConfigError("observability.log_max_bytes too small")


@dataclass(frozen=True, slots=True)
class BrowserConfig:
    """Isolated browser automation.

    ``trust_intercepted_tls`` exists because this environment terminates all TLS at the provider
    egress proxy, which re-signs certificates with its own CA.  Chromium (unlike curl, Python and
    Node) does not read the merged bundle, and its NSS store cannot be provisioned here.  Enabling
    this relaxes certificate verification *for the sandboxed browser process only*, which has no
    route except the allowlisting gateway.  It is off by default and every relaxation is logged.
    """

    enabled: bool = True
    trust_intercepted_tls: bool = False
    viewport: str = "1280x720"
    timeout_s: int = 120

    def validate(self) -> None:
        parts = self.viewport.lower().split("x")
        if len(parts) != 2 or not all(part.isdigit() and int(part) > 0 for part in parts):
            raise ConfigError(f"invalid browser viewport: {self.viewport!r}")
        if not 5 <= self.timeout_s <= 900:
            raise ConfigError("browser.timeout_s out of range (5..900)")


@dataclass(frozen=True, slots=True)
class StorageConfig:
    artifact_quota_mb: int = 5120
    snapshots_per_workspace: int = 10
    postgres_enabled: bool = False
    redis_enabled: bool = False
    object_store: str = "local"


@dataclass(frozen=True, slots=True)
class Settings:
    """Root settings object."""

    paths: PathsConfig
    limits: LimitsConfig = field(default_factory=LimitsConfig)
    api: ApiConfig = field(default_factory=ApiConfig)
    network: NetworkConfig = field(default_factory=NetworkConfig)
    runtime: RuntimeConfig = field(default_factory=RuntimeConfig)
    observability: ObservabilityConfig = field(default_factory=ObservabilityConfig)
    storage: StorageConfig = field(default_factory=StorageConfig)
    browser: BrowserConfig = field(default_factory=BrowserConfig)
    environment_profile: str = "base"
    source_file: Path | None = None

    # -- construction -------------------------------------------------------
    @staticmethod
    def load(config_file: Path | None = None) -> "Settings":
        root = repo_root()
        state = state_root()
        candidate = config_file or _default_config_path(root)
        raw: Mapping[str, Any] = {}
        if candidate and candidate.exists():
            try:
                with candidate.open("rb") as handle:
                    raw = tomllib.load(handle)
            except (OSError, tomllib.TOMLDecodeError) as exc:
                raise ConfigError(f"cannot read {candidate}: {exc}") from exc

        paths = PathsConfig.build(root, state)
        limits = LimitsConfig(
            memory_mb=_env_int("MEMORY_MB", int(_get(raw, "limits.memory_mb", 768))),
            cpu_quota=float(_env("CPU_QUOTA") or _get(raw, "limits.cpu_quota", 1.0)),
            pids_max=_env_int("PIDS_MAX", int(_get(raw, "limits.pids_max", 256))),
            exec_timeout_s=_env_int("EXEC_TIMEOUT_S", int(_get(raw, "limits.exec_timeout_s", 120))),
            max_output_bytes=_env_int(
                "MAX_OUTPUT_BYTES", int(_get(raw, "limits.max_output_bytes", 1_048_576))
            ),
            disk_quota_mb=_env_int("DISK_QUOTA_MB", int(_get(raw, "limits.disk_quota_mb", 2048))),
            max_concurrent=_env_int("MAX_CONCURRENT", int(_get(raw, "limits.max_concurrent", 1))),
            tmpfs_mb=_env_int("TMPFS_MB", int(_get(raw, "limits.tmpfs_mb", 64))),
        )
        api = ApiConfig(
            bind=_env("API_BIND") or str(_get(raw, "api.bind", "127.0.0.1")),
            port=_env_int("API_PORT", int(_get(raw, "api.port", 8420))),
            token=_env("API_TOKEN") or _get(raw, "api.token", None),
            max_body_bytes=_env_int(
                "API_MAX_BODY", int(_get(raw, "api.max_body_bytes", 262_144))
            ),
        )
        allowlist = _get(raw, "network.allowlist_file", "configs/egress-allowlist.toml")
        network = NetworkConfig(
            enabled=_env_bool("NETWORK_ENABLED", bool(_get(raw, "network.enabled", True))),
            proxy_port=_env_int("PROXY_PORT", int(_get(raw, "network.proxy_port", 8888))),
            dns_port=_env_int("DNS_PORT", int(_get(raw, "network.dns_port", 5353))),
            allow_private_targets=_env_bool(
                "ALLOW_PRIVATE_TARGETS", bool(_get(raw, "network.allow_private_targets", False))
            ),
            allow_all=_env_bool("ALLOW_ALL_EGRESS", bool(_get(raw, "network.allow_all", False))),
            subnet_base=str(_get(raw, "network.subnet_base", "10.77.0.0/16")),
            max_connections_per_workspace=_env_int(
                "MAX_CONNECTIONS_PER_WORKSPACE",
                int(_get(raw, "network.max_connections_per_workspace", 64)),
            ),
            allowlist_file=(root / allowlist) if allowlist else None,
        )
        runtime = RuntimeConfig(
            backend=_env("RUNTIME_BACKEND") or str(_get(raw, "runtime.backend", "auto")),
            allow_unsafe_local=_env_bool(
                "ALLOW_UNSAFE_LOCAL", bool(_get(raw, "runtime.allow_unsafe_local", False))
            ),
            workspace_uid=_env_int("WORKSPACE_UID", int(_get(raw, "runtime.workspace_uid", 1000))),
            workspace_gid=_env_int("WORKSPACE_GID", int(_get(raw, "runtime.workspace_gid", 1000))),
            landlock=_env_bool("LANDLOCK", bool(_get(raw, "runtime.landlock", True))),
            seccomp=_env_bool("SECCOMP", bool(_get(raw, "runtime.seccomp", False))),
        )
        observability = ObservabilityConfig(
            log_level=_env("LOG_LEVEL") or str(_get(raw, "observability.log_level", "INFO")),
            log_json=_env_bool("LOG_JSON", bool(_get(raw, "observability.log_json", True))),
            metrics_enabled=_env_bool(
                "METRICS_ENABLED", bool(_get(raw, "observability.metrics_enabled", True))
            ),
            audit_enabled=_env_bool(
                "AUDIT_ENABLED", bool(_get(raw, "observability.audit_enabled", True))
            ),
        )
        storage = StorageConfig(
            artifact_quota_mb=_env_int(
                "ARTIFACT_QUOTA_MB", int(_get(raw, "storage.artifact_quota_mb", 5120))
            ),
            snapshots_per_workspace=_env_int(
                "SNAPSHOTS_PER_WORKSPACE", int(_get(raw, "storage.snapshots_per_workspace", 10))
            ),
            postgres_enabled=_env_bool(
                "POSTGRES_ENABLED", bool(_get(raw, "storage.postgres_enabled", False))
            ),
            redis_enabled=_env_bool(
                "REDIS_ENABLED", bool(_get(raw, "storage.redis_enabled", False))
            ),
            object_store=str(_get(raw, "storage.object_store", "local")),
        )

        browser = BrowserConfig(
            enabled=_env_bool("BROWSER_ENABLED", bool(_get(raw, "browser.enabled", True))),
            trust_intercepted_tls=_env_bool(
                "BROWSER_TRUST_INTERCEPTED_TLS",
                bool(_get(raw, "browser.trust_intercepted_tls", False)),
            ),
            viewport=str(_get(raw, "browser.viewport", "1280x720")),
            timeout_s=_env_int("BROWSER_TIMEOUT_S", int(_get(raw, "browser.timeout_s", 120))),
        )

        settings = Settings(
            paths=paths,
            limits=limits,
            api=api,
            network=network,
            runtime=runtime,
            observability=observability,
            storage=storage,
            browser=browser,
            environment_profile=_env("ENVIRONMENT_PROFILE")
            or str(_get(raw, "defaults.environment_profile", "base")),
            source_file=candidate if candidate and candidate.exists() else None,
        )
        settings.validate()
        return settings

    # -- behaviour ----------------------------------------------------------
    def validate(self) -> None:
        self.limits.validate()
        self.api.validate()
        self.network.validate()
        self.runtime.validate()
        self.observability.validate()
        self.browser.validate()
        if self.limits.max_output_bytes > 64 * 1024 * 1024:
            raise ConfigError("limits.max_output_bytes must be <= 64 MiB")

    def with_overrides(self, **kwargs: Any) -> "Settings":
        """Return a copy with nested sections replaced (used by tests and the CLI)."""
        nested = {k: v for k, v in kwargs.items() if isinstance(v, (LimitsConfig, ApiConfig,
                                                                   NetworkConfig, RuntimeConfig,
                                                                   ObservabilityConfig,
                                                                   StorageConfig,
                                                                   BrowserConfig))}
        flat = {k: v for k, v in kwargs.items() if k not in nested}
        updated = replace(self, **flat) if flat else self
        if nested:
            updated = replace(updated, **nested)
        updated.validate()
        return updated

    def ensure_directories(self) -> None:
        for path in (
            self.paths.workspaces,
            self.paths.images,
            self.paths.artifacts,
            self.paths.snapshots,
            self.paths.logs,
            self.paths.run,
            self.paths.state_db.parent,
            self.paths.env_dir,
        ):
            path.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _fields(obj: Any) -> dict[str, Any]:
        """Field mapping for a slotted dataclass.

        ``vars()`` raises ``TypeError`` on ``slots=True`` dataclasses, which is what every config
        section here is.  ``dataclasses.fields()`` works for both slotted and dict-backed classes.
        """
        if hasattr(obj, "__dict__"):
            return dict(vars(obj))
        return {f.name: getattr(obj, f.name) for f in fields(obj)}

    def to_dict(self) -> dict[str, Any]:
        """Serialisable snapshot with secrets masked (safe for logs and /v1/config)."""
        return {
            "paths": {k: str(v) for k, v in self._fields(self.paths).items()},
            "limits": self._fields(self.limits),
            "api": {
                "bind": self.api.bind,
                "port": self.api.port,
                "token": "[set]" if self.api.token else None,
                "max_body_bytes": self.api.max_body_bytes,
            },
            "network": {
                "enabled": self.network.enabled,
                "proxy_port": self.network.proxy_port,
                "dns_port": self.network.dns_port,
                "allow_all": self.network.allow_all,
                "allow_private_targets": self.network.allow_private_targets,
                "subnet_base": self.network.subnet_base,
                "allowlist_file": str(self.network.allowlist_file)
                if self.network.allowlist_file
                else None,
            },
            "runtime": self._fields(self.runtime),
            "observability": self._fields(self.observability),
            "storage": self._fields(self.storage),
            "browser": self._fields(self.browser),
            "environment_profile": self.environment_profile,
            "source_file": str(self.source_file) if self.source_file else None,
        }

    #: Backwards-compatible alias used by older call sites.
    @property
    def network_allowlist(self) -> Path | None:
        return self.network.allowlist_file


def _default_config_path(root: Path) -> Path | None:
    explicit = os.environ.get("SELF_CONFIG")
    if explicit:
        return Path(explicit).expanduser()
    candidate = root / "configs" / "self.toml"
    return candidate


_cached: Settings | None = None


def get_settings(*, reload: bool = False, config_file: Path | None = None) -> Settings:
    """Process-wide settings singleton."""
    global _cached
    if _cached is None or reload or config_file is not None:
        _cached = Settings.load(config_file)
    return _cached


def reset_settings_cache() -> None:
    global _cached
    _cached = None


__all__ = [
    "Settings",
    "PathsConfig",
    "LimitsConfig",
    "ApiConfig",
    "NetworkConfig",
    "RuntimeConfig",
    "ObservabilityConfig",
    "StorageConfig",
    "BrowserConfig",
    "get_settings",
    "reset_settings_cache",
    "ENV_PREFIX",
]
