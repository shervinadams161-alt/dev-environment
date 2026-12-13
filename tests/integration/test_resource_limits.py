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
    gateway = EgressGateway(bind="0.0.0.0", port=settings.network.proxy_port,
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
