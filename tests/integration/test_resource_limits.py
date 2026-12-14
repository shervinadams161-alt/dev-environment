"""Integration test: cgroup limits must be *enforced*, not merely configured.

This test exists because of § N-15 in ``reports/implementation-notes.md``: every prior claim that
"cgroup limits are enforced" was false. The limits were set correctly on a cgroup that contained no
process, so a 256 MiB workspace could allocate 400 MB. Nothing but allocating past the limit
distinguishes "configured" from "enforced", which is what this test does.

Marked ``privileged``: it creates real cgroups and namespaces. Run with ``scripts/run-tests.sh --all``.
"""

from __future__ import annotations

from pathlib import Path

import pytest

pytestmark = pytest.mark.privileged

CGROUP_ROOT = Path("/sys/fs/cgroup")


def _cgroup_path(workspace_id: str) -> Path:
    return CGROUP_ROOT / f"self-{workspace_id}"


@pytest.fixture()
def workspace(settings):
    """A live 256 MiB workspace, removed afterwards even if the test fails."""
    from infrastructure.networking.proxy import EgressGateway
    from infrastructure.workspace_manager import WorkspaceManager
    from infrastructure.workspace_manager.models import WorkspaceSpec

    manager = WorkspaceManager(settings)
    # Port 0 (ephemeral): these tests exercise cgroups and the sandbox, not egress, and a fixed
    # port would collide with any running `self serve` gateway listener.
    gateway = EgressGateway(bind="127.0.0.1", port=0,
                            policy_for=manager.policy_for)
    gateway.start()
    manager.attach_gateway(gateway)
    manager._proxy_url_for = lambda plan: plan.proxy_url  # noqa: SLF001

    created = manager.create(
        WorkspaceSpec(name=f"limits{pytest.__name__[-6:]}", profile="base", memory_mb=256)
    )
    try:
        yield manager, created
    finally:
        try:
            manager.remove(created.id)
        except Exception:  # pragma: no cover - best effort cleanup
            pass
        gateway.stop()


def test_memory_limit_is_actually_enforced(workspace) -> None:
    """Allocating past the limit must be refused by the kernel, not merely discouraged."""
    manager, ws = workspace

    small = manager.execute(
        ws.id,
        ["python3", "-c",
         "b=bytearray()\n"
         "for _ in range(100): b.extend(b'x'*1024*1024)\n"
         "print('allocated', len(b)//1024//1024, 'MB')"],
        timeout_s=120,
    )
    assert small.exit_code == 0, small.stderr[-400:]
    assert "100 MB" in small.stdout

    large = manager.execute(
        ws.id,
        ["python3", "-c",
         "b=bytearray()\n"
         "for _ in range(400): b.extend(b'x'*1024*1024)\n"
         "print('allocated 400 MB')"],
        timeout_s=180,
    )
    # Either the kernel refuses the allocation (MemoryError) or the OOM killer ends the process.
    # Both are acceptable proof; finishing normally is not.
    assert not (large.exit_code == 0 and "400" in large.stdout), (
        "a 256 MiB workspace allocated 400 MB: the cgroup limit is configured but not applied"
    )


def test_payload_runs_inside_its_own_cgroup(workspace) -> None:
    """The payload must be in ``self-<id>``, not in the host's default cgroup.

    This is the precise regression from N-15: the wrapper pid was attached, the payload was not, and
    ``/proc/self/cgroup`` still said ``0::/user``.
    """
    manager, ws = workspace
    result = manager.execute(ws.id, ["cat", "/proc/self/cgroup"], timeout_s=30)
    assert result.exit_code == 0, result.stderr[-400:]
    assert f"self-{ws.id}" in result.stdout, (
        f"payload is not in its own cgroup; saw {result.stdout.strip()!r}"
    )


@pytest.mark.skipif(not _cgroup_path("probe").parent.is_dir(),
                    reason="cgroup v2 root not readable")
def test_limits_are_written_to_the_workspace_cgroup(workspace) -> None:
    manager, ws = workspace
    manager.execute(ws.id, ["true"], timeout_s=30)
    path = _cgroup_path(ws.id)
    if not path.is_dir():  # cgroup not readable as this uid; the behavioural test above still holds
        pytest.skip("cgroup not readable without root")
    assert (path / "memory.max").read_text().strip() == str(256 * 1024 * 1024)


def test_filesystem_isolation(workspace) -> None:
    """The sandbox must not expose host files outside its own tree."""
    manager, ws = workspace
    result = manager.execute(
        ws.id,
        ["sh", "-c",
         "ls /etc/shadow 2>&1 | head -1; "
         "ls /root 2>&1 | head -1; "
         "echo token=${SELF_API_TOKEN:-none}"],
        timeout_s=30,
    )
    assert "No such file or directory" in result.stdout
    assert "token=none" in result.stdout, "a host secret leaked into the sandbox environment"


def test_no_new_privileges(workspace) -> None:
    """setuid escalation inside the sandbox must be blocked, otherwise the capability bounding set
    (which is broad) could be re-acquired by running a setuid binary."""
    manager, ws = workspace
    result = manager.execute(ws.id, ["grep", "NoNewPrivs", "/proc/self/status"], timeout_s=30)
    assert "NoNewPrivs:\t1" in result.stdout


def test_removal_leaves_no_cgroup_behind(settings) -> None:
    """Removing a workspace must not leave its cgroup behind.

    The runner bind-mounts the workspace's cgroup leaf into the sandbox root at ``root/self-cgroup`` so a
    process inside the namespace can add itself to its own cgroup (§ N-15). A cgroup that is still
    bind-mounted **cannot be removed**: ``rmdir`` returns ``EBUSY``.

    ``remove()`` destroyed the cgroup before tearing anything down, so the mount always outlived it and
    the cgroup leaked. The only symptom was a WARNING (``cgroup.destroy_deferred``), which read as
    cosmetic; in fact ``scripts/recovery/recover.sh`` found debris after ordinary use, not just crashes.

    Reproduced deterministically before the fix ("cgroup after remove: True") with three consecutive
    executions, which is why this test executes more than once: a single execution does not reliably
    leave the mount in place at teardown time, and a test that cannot reproduce the condition cannot
    prove the fix.
    """
    from infrastructure.networking.proxy import EgressGateway
    from infrastructure.workspace_manager import WorkspaceManager
    from infrastructure.workspace_manager.models import WorkspaceSpec

    manager = WorkspaceManager(settings)
    # Port 0 (ephemeral): these tests exercise cgroups and the sandbox, not egress, and a fixed
    # port would collide with any running `self serve` gateway listener.
    gateway = EgressGateway(bind="127.0.0.1", port=0,
                            policy_for=manager.policy_for)
    gateway.start()
    manager.attach_gateway(gateway)
    manager._proxy_url_for = lambda plan: plan.proxy_url  # noqa: SLF001

    created = manager.create(WorkspaceSpec(name="cgcleanup", profile="base", memory_mb=256))
    path = _cgroup_path(created.id)
    try:
        for step in range(3):
            result = manager.execute(created.id, ["sh", "-c", f"echo run{step}"], timeout_s=60)
            assert result.exit_code == 0, result.stderr[-300:]
    finally:
        try:
            manager.remove(created.id)
        finally:
            gateway.stop()

    # Asserted immediately after remove(): any later cleanup would mask the leak, and the point is that
    # ordinary removal leaves nothing behind.
    assert not path.exists(), (
        f"cgroup {path} survived workspace removal. The cgroup is destroyed while it is still "
        "bind-mounted into the rootfs at root/self-cgroup, so rmdir fails with EBUSY and the cgroup "
        "leaks (observed as cgroup.destroy_deferred in the log)."
    )
