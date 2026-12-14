"""Pytest configuration and shared fixtures.

Constraint: this environment has no reachable apt mirror, so third-party packages must be pure-Python
wheels available from PyPI.  Tests therefore use only ``pytest`` plus the standard library.  Anything
requiring root (cgroups, netns) is marked ``privileged`` and skipped unless ``SELF_TEST_PRIVILEGED=1``,
so the suite is honest about what it did and did not prove on the host it ran on.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "privileged: needs root/sudo and kernel features")
    config.addinivalue_line("markers", "slow: takes more than a few seconds")


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    if os.environ.get("SELF_TEST_PRIVILEGED") == "1":
        return
    skip = pytest.mark.skip(reason="set SELF_TEST_PRIVILEGED=1 to run privileged tests")
    for item in items:
        if "privileged" in item.keywords:
            item.add_marker(skip)


@pytest.fixture()
def tmp_logs(tmp_path: Path) -> Path:
    """A log directory with one control-plane stream and one per-workspace exec stream."""
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "self.log").write_text(
        '{"ts":"2026-01-01T00:00:02Z","level":"INFO","logger":"self.api","message":"ok",'
        '"event":"api.request"}\n'
        '{"ts":"2026-01-01T00:00:01Z","level":"ERROR","logger":"self.net","message":"denied",'
        '"event":"egress.denied","workspace":"ws-abc123"}\n',
        encoding="utf-8",
    )
    exec_dir = logs / "ws-abc123"
    exec_dir.mkdir()
    (exec_dir / "ex-001.log").write_text("# exec_id=ex-001\nhello from the sandbox\n",
                                         encoding="utf-8")
    return logs


@pytest.fixture()
def settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Settings isolated to a temp state root so tests never touch var/."""
    monkeypatch.setenv("SELF_STATE_DIR", str(tmp_path / "state"))
    from infrastructure.core.config import get_settings, reset_settings_cache

    reset_settings_cache()
    loaded = get_settings(reload=True)
    loaded.ensure_directories()
    yield loaded
    reset_settings_cache()
