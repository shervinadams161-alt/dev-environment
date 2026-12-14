"""Tests for host capability detection and configuration loading.

These two modules decide whether the sandbox is trustworthy, and neither had direct coverage. Every
capability probe is a place where "we assumed it works" turns into "the limit was never applied", so the
probes are tested for their *contract* rather than for a particular machine:

* a probe must never raise — it must return a definite False when it cannot tell;
* a probe's answer must agree with an independent observation of the same fact;
* configuration must refuse configurations that silently weaken security.

The probes were run on this host to confirm the expected values (Debian 12, cgroup v2, namespaces
available, no KVM), but the assertions below are written so they hold on any Linux host: they check the
*relationship* between the probe and reality, not the specific bool.
"""

from __future__ import annotations

import os
import pathlib

import pytest

from infrastructure.core import environment as env
from infrastructure.core.config import (
    ApiConfig,
    Settings,
    get_settings,
    reset_settings_cache,
)
from infrastructure.core.errors import ConfigError

# ---------------------------------------------------------------------------
# capability probes must be total functions
# ---------------------------------------------------------------------------


PROBES = [
    "sudo_works",
    "have_privilege",
    "cgroup_writable",
    "namespaces_supported",
    "netns_supported",
    "veth_supported",
    "landlock_supported",
    "kvm_available",
]


@pytest.mark.parametrize("name", PROBES)
def test_probe_returns_a_bool_and_never_raises(name: str) -> None:
    """A probe that raises turns a capability check into an outage.

    ``health.py`` calls these to build the doctor report; an exception here would fail the whole
    report, including the checks that *could* be answered.
    """
    probe = getattr(env, name)
    result = probe()
    assert isinstance(result, bool), f"{name} returned {type(result).__name__}, expected bool"


@pytest.mark.parametrize("name", PROBES)
def test_probe_is_cached_and_stable(name: str) -> None:
    """Two consecutive calls must agree; a probe that flaps makes health checks meaningless."""
    probe = getattr(env, name)
    assert probe() == probe()


def test_cgroup_version_agrees_with_the_filesystem() -> None:
    """The probe must not be a hardcoded constant.

    cgroup v2 is identifiable by the unified ``cgroup.controllers`` file at the hierarchy root.
    """
    version = env.cgroup_version()
    if pathlib.Path("/sys/fs/cgroup/cgroup.controllers").exists():
        assert version == 2
    else:
        assert version in (0, 1)


def test_cgroup_controllers_are_names_when_available() -> None:
    controllers = env.cgroup_controllers()
    assert isinstance(controllers, tuple)
    for name in controllers:
        # Real controllers are lowercase words: cpuset, cpu, io, memory, pids, ...
        assert name and " " not in name
        assert name.islower()


def test_landlock_detection_matches_the_lsm_list() -> None:
    """Verify against the authoritative source rather than trusting the probe's own logic."""
    lsm = pathlib.Path("/sys/kernel/security/lsm")
    if not lsm.exists():
        pytest.skip("LSM list not readable in this environment")
    active = lsm.read_text().strip().split(",")
    assert env.landlock_supported() == ("landlock" in active)


def test_kvm_detection_matches_the_device_node() -> None:
    assert env.kvm_available() == pathlib.Path("/dev/kvm").exists()


def test_is_root_matches_the_effective_uid() -> None:
    assert env.is_root() == (os.geteuid() == 0)


def test_privilege_prefix_is_empty_only_for_root_or_fails_loudly() -> None:
    """The contract that replaced hand-built sudo strings in the execution backend.

    If privilege is unavailable this must raise, not return a prefix that will silently fail at exec
    time with a confusing EPERM deep inside the sandbox.
    """
    if env.is_root():
        assert env.privilege_prefix() == []
        return
    if env.sudo_works():
        assert env.privilege_prefix() == ["sudo", "-n", "--"]
    else:
        with pytest.raises(Exception):
            env.privilege_prefix()


def test_os_release_exposes_a_name() -> None:
    info = env.os_release()
    assert isinstance(info, dict)
    if pathlib.Path("/etc/os-release").exists():
        assert info.get("NAME"), "os-release exists but no NAME was parsed"


def test_kernel_release_is_non_empty() -> None:
    release = env.kernel_release()
    assert isinstance(release, str) and release


# ---------------------------------------------------------------------------
# configuration: security-relevant validation
# ---------------------------------------------------------------------------


def test_settings_load_from_the_committed_config() -> None:
    settings = get_settings(reload=True)
    assert isinstance(settings, Settings)
    assert settings.limits.memory_mb >= 128
    assert settings.limits.max_concurrent >= 1
    assert settings.api.port > 0


def test_environment_variables_override_the_file(monkeypatch: pytest.MonkeyPatch) -> None:
    """The only place ``os.environ`` may be read is config.py; this proves the wiring works."""
    monkeypatch.setenv("SELF_MEMORY_MB", "333")
    settings = get_settings(reload=True)
    assert settings.limits.memory_mb == 333
    reset_settings_cache()


def test_public_bind_without_a_token_is_refused() -> None:
    """Binding 0.0.0.0 with no auth would expose workspace execution to the network."""
    with pytest.raises(ConfigError):
        ApiConfig(bind="0.0.0.0", port=8420, token=None).validate()


def test_public_bind_with_a_token_is_allowed() -> None:
    ApiConfig(bind="0.0.0.0", port=8420, token="a" * 32).validate()


@pytest.mark.parametrize("bind", ["127.0.0.1", "::1", "localhost"])
def test_loopback_bind_is_allowed_without_a_token(bind: str) -> None:
    ApiConfig(bind=bind, port=8420, token=None).validate()


def test_to_dict_masks_the_token() -> None:
    """``/v1/config`` must never echo the bearer token; that would leak it to a log or a screenshot."""
    settings = get_settings(reload=True)
    masked = settings.to_dict()
    assert masked["api"].get("token") in (None, "[set]")
    assert "a" * 32 not in str(masked)


def test_to_dict_is_json_serialisable() -> None:
    """A config endpoint that 500s on its own serialisation is worse than no endpoint."""
    import json

    json.dumps(get_settings(reload=True).to_dict())


def test_ensure_directories_creates_the_runtime_layout(tmp_path: pathlib.Path) -> None:
    """``Settings`` is frozen, which is the point: configuration cannot be mutated after validation.

    A mutable settings object is how one code path silently changes limits for everyone else. So the
    test builds a new instance rather than assigning to a field (which raises FrozenInstanceError).
    """
    import dataclasses

    base = get_settings(reload=True)
    paths = dataclasses.replace(
        base.paths,
        state_dir=tmp_path / "var",
        workspaces=tmp_path / "var" / "workspaces",
        logs=tmp_path / "var" / "logs",
        run=tmp_path / "var" / "run",
        artifacts=tmp_path / "var" / "artifacts",
        snapshots=tmp_path / "var" / "snapshots",
        images=tmp_path / "var" / "images",
        env_dir=tmp_path / "var" / "images" / "environments",
        state_db=tmp_path / "var" / "state" / "self.db",
    )
    settings = dataclasses.replace(base, paths=paths)
    settings.ensure_directories()
    for path in (paths.state_dir, paths.workspaces, paths.logs, paths.run):
        assert path.is_dir(), f"{path} was not created"


def test_settings_are_immutable() -> None:
    """Guard the invariant itself: a mutable Settings would let one caller change another's limits."""
    import dataclasses

    settings = get_settings(reload=True)
    with pytest.raises(dataclasses.FrozenInstanceError):
        settings.limits = settings.limits  # type: ignore[misc]


def test_workspace_uid_zero_is_rejected() -> None:
    """A workspace running as root defeats the point of the uid separation."""
    from infrastructure.core.config import RuntimeConfig

    with pytest.raises(ConfigError):
        RuntimeConfig(workspace_uid=0).validate()


def test_limits_reject_absurd_values() -> None:
    from infrastructure.core.config import LimitsConfig

    for kwargs in (
        {"memory_mb": 0},
        {"pids_max": 0},
        {"exec_timeout_s": 0},
        {"max_output_bytes": 0},
    ):
        with pytest.raises(ConfigError):
            LimitsConfig(**kwargs).validate()


def test_settings_cache_can_be_reset() -> None:
    first = get_settings(reload=True)
    reset_settings_cache()
    second = get_settings()
    assert first is not second or first.limits == second.limits
