"""Integration test: ``scripts/recovery/recover.sh`` must remove orphans only.

Report S-15 reproduced the original script deleting a *live* workspace's netns, cgroup and gateway
interface: every subsequent execution failed until POST /start rebuilt them.  The fix classifies
each piece of debris against the state database and touches nothing that belongs to a recorded
workspace.  This test fabricates one orphan of each kind next to one live workspace and asserts
the split.

Marked ``privileged``: it creates real cgroups and namespaces.  Run with ``scripts/run-tests.sh --all``.
"""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.privileged

REPO_ROOT = Path(__file__).resolve().parents[2]

ORPHAN_ID = "ws-orphan-test"


def test_recover_removes_orphans_and_keeps_live_workspaces(settings):
    from infrastructure.core.environment import run_privileged
    from infrastructure.execution_runtime.cgroups import CgroupManager
    from infrastructure.networking.netns import NetworkManager, plan_for
    from infrastructure.workspace_manager import WorkspaceManager
    from infrastructure.workspace_manager.models import WorkspaceSpec

    # The `settings` fixture already exports SELF_STATE_DIR for this process *and* any
    # subprocess; recover.sh resolves the same database through get_settings().
    manager = WorkspaceManager(settings)
    workspace = manager.create(WorkspaceSpec(name="recover-live-test", profile="base"), start=True)
    try:
        plan = plan_for(workspace.id, int(workspace.net_index), settings.network.subnet_base)
        cg = CgroupManager()
        assert cg.exists(workspace.id), "live workspace cgroup must exist"
        assert manager.networks.exists(plan), "live workspace netns must exist"

        # Fabricate one orphan of each kind (names a crashed run could plausibly leave).
        run_privileged(["ip", "netns", "add", f"self-ws-{ORPHAN_ID}"], timeout=15)
        run_privileged(["mkdir", "-p", f"/sys/fs/cgroup/self-{ORPHAN_ID}"], timeout=15)
        try:
            result = subprocess.run(
                ["bash", "scripts/recovery/recover.sh", "--yes"],
                cwd=REPO_ROOT, capture_output=True, text=True, timeout=180,
            )
            output = result.stdout + result.stderr

            # Orphans are gone.
            ns_list = subprocess.run(
                ["ip", "netns", "list"], capture_output=True, text=True, timeout=15
            ).stdout
            assert f"self-ws-{ORPHAN_ID}" not in ns_list, output
            assert not Path(f"/sys/fs/cgroup/self-{ORPHAN_ID}").exists(), output

            # The live workspace's resources are untouched ...
            assert cg.exists(workspace.id), output
            assert manager.networks.exists(plan), output
            # ... and it still executes.
            result_exec = manager.execute(workspace.id, ["echo", "post-recovery-ok"])
            assert result_exec.exit_code == 0
            assert "post-recovery-ok" in result_exec.stdout
        finally:
            run_privileged(["ip", "netns", "del", f"self-ws-{ORPHAN_ID}"], timeout=15)
            run_privileged(["rmdir", f"/sys/fs/cgroup/self-{ORPHAN_ID}"], timeout=15)
    finally:
        manager.remove(workspace.id)


def test_recover_dry_run_changes_nothing(settings):
    import subprocess as sp

    from infrastructure.core.environment import run_privileged
    from infrastructure.workspace_manager import WorkspaceManager
    from infrastructure.workspace_manager.models import WorkspaceSpec

    manager = WorkspaceManager(settings)
    workspace = manager.create(WorkspaceSpec(name="recover-dry-test", profile="base"), start=True)
    try:
        run_privileged(["ip", "netns", "add", f"self-ws-{ORPHAN_ID}"], timeout=15)
        try:
            result = sp.run(
                ["bash", "scripts/recovery/recover.sh", "--dry-run"],
                cwd=REPO_ROOT, capture_output=True, text=True, timeout=180,
            )
            # Dry run reports the orphan but leaves it in place.
            assert f"self-ws-{ORPHAN_ID}" in result.stdout
            ns_list = sp.run(
                ["ip", "netns", "list"], capture_output=True, text=True, timeout=15
            ).stdout
            assert f"self-ws-{ORPHAN_ID}" in ns_list
        finally:
            run_privileged(["ip", "netns", "del", f"self-ws-{ORPHAN_ID}"], timeout=15)
    finally:
        manager.remove(workspace.id)
