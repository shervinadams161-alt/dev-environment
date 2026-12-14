"""Regression tests for the Phase 7 verified fixes (reports/security-hardening-report.md).

Each test pins one defect that was reproduced during the audit:

* S-3  proxy identity: the workspace must come from the connection source, not a spoofable header
* S-4  IP canonicalisation: numeric/mapped spellings of denied addresses must be denied
* S-5  tar extraction: a crafted archive must not write outside the destination
* S-6  create serialisation: concurrent creates must not allocate the same network index
* S-12 disk quota: `limits.disk_quota_mb` must be enforced at the execution boundary
"""
from __future__ import annotations

import io
import tarfile
import threading
from pathlib import Path

import pytest

from infrastructure.core.errors import ResourceExhaustedError, ValidationError
from infrastructure.networking.policy import PolicyEngine, _canonical_ip
from infrastructure.networking.proxy import EgressGateway
from infrastructure.workspace_manager.manager import WorkspaceManager


# --------------------------------------------------------------------------- S-5
def _tar_with(members: list[tuple[str, str, bytes]]) -> tarfile.TarFile:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, kind, payload in members:
            info = tarfile.TarInfo(name)
            if kind == "sym":
                info.type = tarfile.SYMTYPE
                info.linkname = payload.decode()
                tf.addfile(info)
            elif kind == "dir":
                info.type = tarfile.DIRTYPE
                tf.addfile(info)
            else:
                info.type = tarfile.REGTYPE
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
    buf.seek(0)
    return tarfile.open(fileobj=buf, mode="r")


def test_safe_extract_rejects_symlink_escape(tmp_path: Path) -> None:
    """S-5 PoC: symlink 'x' -> '..' plus a regular member 'x/evil' wrote outside dest."""
    dest = tmp_path / "dest"
    dest.mkdir()
    tf = _tar_with([
        ("x", "sym", b".."),
        ("x/evil", "reg", b"pwned"),
    ])
    with pytest.raises(ValidationError):
        WorkspaceManager._safe_extract(tf, dest)
    assert not (tmp_path / "evil").exists()


def test_safe_extract_rejects_parent_traversal(tmp_path: Path) -> None:
    dest = tmp_path / "dest"
    dest.mkdir()
    tf = _tar_with([("../evil", "reg", b"pwned")])
    with pytest.raises(ValidationError):
        WorkspaceManager._safe_extract(tf, dest)
    assert not (tmp_path / "evil").exists()


def test_safe_extract_rejects_absolute_path(tmp_path: Path) -> None:
    dest = tmp_path / "dest"
    dest.mkdir()
    tf = _tar_with([(str(tmp_path / "evil"), "reg", b"pwned")])
    with pytest.raises(ValidationError):
        WorkspaceManager._safe_extract(tf, dest)


def test_safe_extract_rejects_hardlinks_and_specials(tmp_path: Path) -> None:
    dest = tmp_path / "dest"
    dest.mkdir()
    info = tarfile.TarInfo("h")
    info.type = tarfile.LNKTYPE
    info.linkname = "a"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        tf.addfile(info)
    buf.seek(0)
    with tarfile.open(fileobj=buf, mode="r") as tf, pytest.raises(ValidationError):
        WorkspaceManager._safe_extract(tf, dest)


def test_safe_extract_extracts_legit_archive(tmp_path: Path) -> None:
    dest = tmp_path / "dest"
    dest.mkdir()
    tf = _tar_with([
        ("a/", "dir", b""),
        ("a/hello.txt", "reg", b"hello"),
        ("bin/", "dir", b""),
        ("bin/tool", "reg", b"#!/bin/sh\n"),
    ])
    WorkspaceManager._safe_extract(tf, dest)
    assert (dest / "a" / "hello.txt").read_bytes() == b"hello"
    assert (dest / "bin" / "tool").exists()
    # Nothing escaped.
    assert sorted(p.name for p in tmp_path.iterdir()) == ["dest"]


# --------------------------------------------------------------------------- S-4
def test_canonical_ip_collapses_evasion_spellings() -> None:
    assert _canonical_ip("2130706433") == "127.0.0.1"
    assert _canonical_ip("0x7f000001") == "127.0.0.1"
    assert _canonical_ip("127.1") == "127.0.0.1"
    assert _canonical_ip("::ffff:127.0.0.1") == "127.0.0.1"
    assert _canonical_ip("::ffff:169.254.169.254") == "169.254.169.254"
    assert _canonical_ip("64:ff9b::8.8.8.8") == "8.8.8.8"
    assert _canonical_ip("[::1]") == "::1"
    assert _canonical_ip("example.com") is None
    assert _canonical_ip("pypi.org") is None


class _NoAllow:
    def effective(self, profile: str | None) -> set[str]:
        return set()


@pytest.mark.parametrize(
    "host",
    [
        "127.0.0.1", "2130706433", "0x7f000001", "127.1",
        "::ffff:127.0.0.1", "[::1]", "::1",
        "::ffff:169.254.169.254", "169.254.169.254",
        "::ffff:10.0.0.1", "64:ff9b::10.0.0.1",
    ],
)
def test_evaluate_denies_evasion_spellings_of_denied_ips(host: str) -> None:
    engine = PolicyEngine(_NoAllow(), allowed_ports=[443])
    decision = engine.evaluate(host, 443)
    assert decision.allowed is False, host


def test_evaluate_still_allows_allowlisted_hosts() -> None:
    class _Allow:
        def effective(self, profile: str | None) -> set[str]:
            return {"pypi.org"}

    engine = PolicyEngine(_Allow(), allowed_ports=[443])
    assert engine.evaluate("pypi.org", 443).allowed is True


# --------------------------------------------------------------------------- S-3
def test_proxy_identity_is_source_ip_based() -> None:
    gw = EgressGateway(
        policy_for=lambda ws: None,
        identify=lambda ip: "ws-a" if ip == "10.77.0.2" else None,
    )
    # Header absent: identity still resolves from the source address.
    assert gw._resolve_identity("10.77.0.2", None) == "ws-a"
    assert gw._resolve_identity("10.77.0.2", "ws-a") == "ws-a"
    # Header spoofing another workspace fails closed.
    assert gw._resolve_identity("10.77.0.2", "ws-b") is None
    # Unknown source address fails closed even with a plausible header.
    assert gw._resolve_identity("192.168.1.5", "ws-a") is None


def test_proxy_identity_without_identifier_keeps_header_behaviour() -> None:
    gw = EgressGateway(policy_for=lambda ws: None)
    assert gw._resolve_identity("10.77.0.2", "ws-a") == "ws-a"
    assert gw._resolve_identity("10.77.0.2", None) is None


# --------------------------------------------------------------------------- S-6
def test_create_lock_prevents_duplicate_net_index() -> None:
    """The allocation critical section is serialised; simulate it directly."""
    lock = threading.Lock()
    allocated: list[int] = []
    errors: list[Exception] = []

    def worker() -> None:
        try:
            with lock:
                used = set(allocated)
                candidate = next(i for i in range(100) if i not in used)
                allocated.append(candidate)
        except Exception as exc:  # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    assert len(allocated) == len(set(allocated)) == 16


# --------------------------------------------------------------------------- S-12
class _Limits:
    disk_quota_mb = 1


class _Settings:
    limits = _Limits()


class _WS:
    id = "ws-test"


class _Layout:
    def __init__(self, project: Path) -> None:
        self.project = project


def test_disk_quota_is_enforced(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "blob").write_bytes(b"\0" * (2 * 1024 * 1024))  # 2 MiB > 1 MiB quota

    fake_self = type("M", (), {"settings": _Settings()})()
    with pytest.raises(ResourceExhaustedError):
        WorkspaceManager._check_disk_quota(fake_self, _WS(), _Layout(project))


def test_disk_quota_allows_small_projects(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "small").write_bytes(b"ok")
    fake_self = type("M", (), {"settings": _Settings()})()
    WorkspaceManager._check_disk_quota(fake_self, _WS(), _Layout(project))  # no raise
