"""Tests for infrastructure.api.

These run the real server on an ephemeral loopback port against a stub manager, so routing, auth,
error mapping and request limits are exercised over actual HTTP rather than by calling handlers
directly.  A handler called in-process proves the function works; a request over the socket proves the
contract an agent will rely on.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any

import pytest

from infrastructure.api.server import ApiError, Router, SelfApiServer, _classify
from infrastructure.core.errors import (
    ConflictError,
    NotFoundError,
    ResourceExhaustedError,
    UnavailableError,
    ValidationError,
)


# ---------------------------------------------------------------------------
# A stub manager implementing exactly the surface the API uses
# ---------------------------------------------------------------------------


@dataclass
class StubWorkspace:
    id: str = "ws-test1"
    name: str = "test"
    profile: str = "base"
    state: str = "ready"
    created_at: str = "2026-01-01T00:00:00Z"
    updated_at: str = "2026-01-01T00:00:00Z"
    memory_mb: int = 512
    cpu_quota: float = 1.0
    pids_max: int = 128
    netns: str | None = None
    last_error: str | None = None


@dataclass
class StubExec:
    exec_id: str = "ex-1"
    exit_code: int = 0
    timed_out: bool = False
    oom_killed: bool = False
    duration_ms: float = 5.0
    stdout: str = "ok\n"
    stderr: str = ""
    truncated: bool = False


class StubManager:
    backend_name = "stub"

    def __init__(self) -> None:
        self.calls: list[tuple[str, Any]] = []
        self.fail: Exception | None = None

    def _maybe_fail(self) -> None:
        if self.fail is not None:
            raise self.fail

    def list(self, include_removed: bool = False) -> list[StubWorkspace]:
        return [StubWorkspace()]

    def resolve(self, ref: str) -> StubWorkspace:
        if ref != "ws-test1":
            raise NotFoundError("no such workspace", workspace=ref)
        return StubWorkspace()

    def create(self, spec: Any, start: bool = True) -> StubWorkspace:
        self._maybe_fail()
        self.calls.append(("create", spec))
        return StubWorkspace(name=spec.name, profile=spec.profile)

    def start(self, workspace_id: str) -> StubWorkspace:
        return StubWorkspace()

    def stop(self, workspace_id: str) -> StubWorkspace:
        return StubWorkspace()

    def remove(self, workspace_id: str, preserve_project: bool = False) -> StubWorkspace:
        return StubWorkspace(state="removed")

    def execute(self, workspace_id: str, argv: list[str], **kwargs: Any) -> StubExec:
        self._maybe_fail()
        self.calls.append(("execute", (argv, kwargs)))
        if kwargs.get("timeout_s"):
            return StubExec(timed_out=True, exit_code=None)
        return StubExec()

    def snapshot(self, workspace_id: str, note: str | None = None) -> dict[str, Any]:
        return {"id": "snap-1", "note": note}

    def list_snapshots(self, workspace_id: str) -> list[dict[str, Any]]:
        return [{"id": "snap-1"}]

    def install_toolchain(self, workspace_id: str, name: str) -> dict[str, Any]:
        return {"toolchain": name, "ok": True}


@pytest.fixture()
def api(settings, tmp_path):
    from infrastructure.monitoring import LogAggregator

    manager = StubManager()
    server = SelfApiServer(
        manager=manager,
        settings=settings,
        logs_aggregator=LogAggregator(settings.paths.logs),
        health=None,
        bind="127.0.0.1",
        port=0,
        token=None,
    )
    server.start()
    server.stub = manager  # type: ignore[attr-defined]
    yield server
    server.stop()


def request(
    server: SelfApiServer, method: str, path: str, body: Any = None, token: str | None = None
) -> tuple[int, dict[str, Any]]:
    host, port = server.address
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"} if data else {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(f"http://{host}:{port}{path}", data=data, method=method,
                                 headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=10) as response:
            return response.status, json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


# ---------------------------------------------------------------------------
# routing
# ---------------------------------------------------------------------------


def test_router_captures_path_parameters() -> None:
    router = Router()
    router.add("GET", "/v1/workspaces/{wid}/snapshots", lambda r, p: None)
    handler, params, auth = router.resolve("GET", "/v1/workspaces/ws-1/snapshots")
    assert params == {"wid": "ws-1"}
    assert auth is True


def test_router_rejects_traversal_in_path_segments() -> None:
    """A ``{wid}`` capture must not span ``/`` — otherwise ``..`` could address other routes."""
    router = Router()
    router.add("GET", "/v1/workspaces/{wid}", lambda r, p: None)
    with pytest.raises(ApiError) as excinfo:
        router.resolve("GET", "/v1/workspaces/../../etc/passwd")
    assert excinfo.value.status == 404


def test_router_distinguishes_405_from_404() -> None:
    router = Router()
    router.add("GET", "/v1/thing", lambda r, p: None)
    with pytest.raises(ApiError) as not_allowed:
        router.resolve("DELETE", "/v1/thing")
    assert not_allowed.value.status == 405
    assert not_allowed.value.details["allowed"] == ["GET"]

    with pytest.raises(ApiError) as missing:
        router.resolve("GET", "/v1/nothing")
    assert missing.value.status == 404


# ---------------------------------------------------------------------------
# read endpoints
# ---------------------------------------------------------------------------


def test_index_returns_html_landing_page(api: SelfApiServer) -> None:
    """Opening the API in a browser must show the service, not a JSON 'no route for GET /'."""
    host, port = api.address
    with urllib.request.urlopen(f"http://{host}:{port}/", timeout=10) as response:
        assert response.status == 200
        assert response.headers["Content-Type"].startswith("text/html")
        body = response.read().decode("utf-8")
    assert "SELF API" in body
    assert "/v1/health" in body
    assert "running" in body


def test_index_is_public_even_when_a_token_is_configured(settings) -> None:
    """A landing page behind auth is useless: you cannot read it to learn how to authenticate."""
    server = SelfApiServer(
        manager=StubManager(), settings=settings, bind="127.0.0.1", port=0, token="t0ken"
    )
    server.start()
    try:
        host, port = server.address
        with urllib.request.urlopen(f"http://{host}:{port}/", timeout=10) as response:
            assert response.status == 200
    finally:
        server.stop()


def test_index_escapes_interpolated_values() -> None:
    from infrastructure.api.server import _escape_html

    assert _escape_html('<script>"x"</script>') == "&lt;script&gt;&quot;x&quot;&lt;/script&gt;"



def test_version_and_workspace_listing(api: SelfApiServer) -> None:
    status, body = request(api, "GET", "/v1/version")
    assert status == 200
    assert body["api"] == "v1"
    assert body["backend"] == "stub"

    status, body = request(api, "GET", "/v1/workspaces")
    assert status == 200
    assert body["workspaces"][0]["id"] == "ws-test1"


def test_profiles_endpoint_reads_the_real_profile_directory(api: SelfApiServer) -> None:
    status, body = request(api, "GET", "/v1/profiles")
    assert status == 200
    assert body["count"] >= 5
    assert "base" in body["profiles"]


def test_config_endpoint_never_leaks_the_token(settings) -> None:
    """The config view is for operators; a token in it would be a credential disclosure."""
    token = "super-secret-value"
    server = SelfApiServer(
        manager=StubManager(), settings=settings, bind="127.0.0.1", port=0, token=token
    )
    server.start()
    try:
        status, body = request(server, "GET", "/v1/config", token=token)
        assert status == 200
        assert token not in json.dumps(body)
        assert body["config"]["api"]["token"] == "[set]"
    finally:
        server.stop()


# ---------------------------------------------------------------------------
# exec
# ---------------------------------------------------------------------------


def test_exec_passes_argv_through_verbatim(api: SelfApiServer) -> None:
    status, body = request(
        api, "POST", "/v1/workspaces/ws-test1/exec", {"argv": ["python3", "-c", "print(1)"]}
    )
    assert status == 200
    assert body["execution"]["stdout"] == "ok\n"
    argv, _kwargs = api.stub.calls[-1][1]
    assert argv == ["python3", "-c", "print(1)"]


def test_exec_rejects_a_shell_string(api: SelfApiServer) -> None:
    """Accepting a command string would invite shell=True somewhere downstream."""
    status, body = request(api, "POST", "/v1/workspaces/ws-test1/exec", {"command": "ls -la"})
    assert status == 400
    assert body["error"]["code"] == "invalid_argv"


def test_exec_rejects_non_string_argv_entries(api: SelfApiServer) -> None:
    status, body = request(api, "POST", "/v1/workspaces/ws-test1/exec", {"argv": ["ls", 5]})
    assert status == 400


def test_exec_rejects_invalid_timeout(api: SelfApiServer) -> None:
    status, _ = request(api, "POST", "/v1/workspaces/ws-test1/exec",
                        {"argv": ["ls"], "timeout_s": -1})
    assert status == 400


def test_nonzero_exit_is_a_successful_request(api: SelfApiServer) -> None:
    """The HTTP call succeeded even though the command failed; conflating them breaks retries."""
    api.stub.execute = lambda *a, **k: StubExec(exit_code=2, stdout="", stderr="boom")
    status, body = request(api, "POST", "/v1/workspaces/ws-test1/exec", {"argv": ["false"]})
    assert status == 200
    assert body["execution"]["exit_code"] == 2


def test_timeout_is_reported_in_the_body(api: SelfApiServer) -> None:
    status, body = request(
        api, "POST", "/v1/workspaces/ws-test1/exec", {"argv": ["sleep", "9"], "timeout_s": 1}
    )
    assert status == 200
    assert body["execution"]["timed_out"] is True


# ---------------------------------------------------------------------------
# file read and usage
# ---------------------------------------------------------------------------


@pytest.fixture()
def workspace_with_files(api: SelfApiServer, tmp_path) -> SelfApiServer:
    """Point the stub manager's handle() at a real temp project tree."""
    from infrastructure.execution_runtime.namespace_backend import Layout
    from infrastructure.workspace_manager.manager import WorkspaceHandle

    project = tmp_path / "project"
    project.mkdir()
    (project / "hello.txt").write_text("hello world\n", encoding="utf-8")
    (project / "blob.bin").write_bytes(b"\x00\x01\x02\xff\xfe")

    layout = Layout(
        base=tmp_path, root=tmp_path / "root", project=project,
        state=tmp_path / "state", logs=tmp_path / "logs", image=tmp_path / "image",
    )

    class StubPreparer:
        def claim_project(self, *_a): return None
        def finalise(self): return None

    api.stub.handle = lambda _w: WorkspaceHandle(
        workspace=StubWorkspace(), layout=layout, preparer=StubPreparer(),
        profile_name="base", profile_env={}, net_plan=None,
    )
    return api


def test_read_file_returns_content(workspace_with_files: SelfApiServer) -> None:
    status, body = request(workspace_with_files, "GET",
                           "/v1/workspaces/ws-test1/files?path=hello.txt")
    assert status == 200
    assert body["content"] == "hello world\n"
    assert body["truncated"] is False


def test_read_file_rejects_traversal_out_of_the_workspace(workspace_with_files: SelfApiServer) -> None:
    """The agent can create symlinks and '..' paths; the containment check must hold after resolve()."""
    for attempt in ("../outside.txt", "../../../../etc/passwd", "a/../../../../etc/passwd"):
        status, body = request(
            workspace_with_files, "GET",
            f"/v1/workspaces/ws-test1/files?path={attempt}",
        )
        assert status in (403, 404), (attempt, status, body)
        assert "content" not in body


def test_read_file_rejects_symlink_escape(workspace_with_files: SelfApiServer, tmp_path) -> None:
    project = workspace_with_files.stub.handle(None).layout.project
    secret = tmp_path / "secret.txt"
    secret.write_text("do not read me", encoding="utf-8")
    (project / "link.txt").symlink_to(secret)

    status, body = request(workspace_with_files, "GET",
                           "/v1/workspaces/ws-test1/files?path=link.txt")
    assert status == 403
    assert "do not read me" not in json.dumps(body)


def test_read_file_refuses_binary(workspace_with_files: SelfApiServer) -> None:
    status, body = request(workspace_with_files, "GET",
                           "/v1/workspaces/ws-test1/files?path=blob.bin")
    assert status == 415
    assert body["error"]["code"] == "binary_file"


def test_read_file_requires_a_path(workspace_with_files: SelfApiServer) -> None:
    status, body = request(workspace_with_files, "GET", "/v1/workspaces/ws-test1/files")
    assert status == 400
    assert body["error"]["code"] == "invalid_path"


def test_read_file_truncates_at_max_bytes(workspace_with_files: SelfApiServer) -> None:
    status, body = request(
        workspace_with_files, "GET",
        "/v1/workspaces/ws-test1/files?path=hello.txt&max_bytes=5",
    )
    assert status == 200
    assert body["content"] == "hello"
    assert body["truncated"] is True


def test_usage_reports_limits_and_observed_side_by_side(api: SelfApiServer) -> None:
    """A limit that is set but not applied is indistinguishable from one that is, unless you see both."""
    api.manager = api.manager  # manager attribute is used by _usage via resolve
    status, body = request(api, "GET", "/v1/workspaces/ws-test1/usage")
    assert status == 200
    assert body["limits"]["memory_mb"] == 512
    assert "observed" in body


# ---------------------------------------------------------------------------
# error mapping
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (ValidationError("bad"), 400),
        (NotFoundError("gone"), 404),
        (ConflictError("exists"), 409),
        (UnavailableError("down"), 503),
        (ResourceExhaustedError("full"), 429),
    ],
)
def test_domain_errors_map_to_meaningful_status_codes(
    api: SelfApiServer, error: Exception, expected: int
) -> None:
    api.stub.fail = error
    status, body = request(api, "POST", "/v1/workspaces", {"name": "x"})
    assert status == expected
    assert "code" in body["error"]
    assert "message" in body["error"]


def test_unexpected_exception_does_not_leak_internals(api: SelfApiServer) -> None:
    """A stack trace in a response body is an information disclosure."""
    api.stub.fail = RuntimeError("connection to 10.0.0.5:5432 failed with password hunter2")
    status, body = request(api, "POST", "/v1/workspaces", {"name": "x"})
    assert status == 500
    assert body["error"]["code"] == "internal_error"
    assert "hunter2" not in json.dumps(body)
    assert "Traceback" not in json.dumps(body)


def test_unknown_workspace_returns_404(api: SelfApiServer) -> None:
    status, body = request(api, "GET", "/v1/workspaces/ws-missing")
    assert status == 404
    assert body["error"]["code"] == "not_found"


def test_invalid_json_body_is_rejected_cleanly(api: SelfApiServer) -> None:
    host, port = api.address
    req = urllib.request.Request(
        f"http://{host}:{port}/v1/workspaces", data=b"{not json",
        method="POST", headers={"Content-Type": "application/json"},
    )
    try:
        urllib.request.urlopen(req, timeout=10)
        raise AssertionError("expected a 400")
    except urllib.error.HTTPError as exc:
        assert exc.code == 400
        assert json.loads(exc.read())["error"]["code"] == "invalid_json"


def test_oversized_body_is_refused_before_it_is_read(api: SelfApiServer) -> None:
    api.max_body_bytes = 64
    status, body = request(api, "POST", "/v1/workspaces", {"name": "x" * 500})
    assert status == 413
    assert body["error"]["code"] == "body_too_large"


# ---------------------------------------------------------------------------
# authentication
# ---------------------------------------------------------------------------


def test_requests_require_a_bearer_token_when_configured(settings) -> None:
    server = SelfApiServer(
        manager=StubManager(), settings=settings, bind="127.0.0.1", port=0, token="t0ken"
    )
    server.start()
    try:
        assert request(server, "GET", "/v1/workspaces")[0] == 401
        assert request(server, "GET", "/v1/workspaces", token="wrong")[0] == 401
        assert request(server, "GET", "/v1/workspaces", token="t0ken")[0] == 200
    finally:
        server.stop()


def test_health_and_version_are_public_but_data_is_not(settings) -> None:
    """Probes must not need a credential; workspace data must."""
    server = SelfApiServer(
        manager=StubManager(), settings=settings, bind="127.0.0.1", port=0, token="t0ken"
    )
    server.start()
    try:
        assert request(server, "GET", "/v1/version")[0] == 200
        assert request(server, "GET", "/v1/health")[0] in (200, 503)
        assert request(server, "GET", "/v1/workspaces")[0] == 401
    finally:
        server.stop()


def test_refuses_to_bind_a_public_address_without_a_token(settings) -> None:
    """An unauthenticated API on 0.0.0.0 is remote code execution with a JSON front end."""
    server = SelfApiServer(
        manager=StubManager(), settings=settings, bind="0.0.0.0", port=0, token=None
    )
    with pytest.raises(ApiError) as excinfo:
        server.start()
    assert excinfo.value.code == "insecure_bind"


def test_classify_covers_every_self_error_subclass() -> None:
    """A new error class must not silently fall through to 500."""
    import inspect

    from infrastructure.core import errors

    known = {"ConfigError", "ValidationError", "NotFoundError", "ConflictError",
             "PermissionDeniedError", "UnavailableError", "ResourceExhaustedError",
             "SandboxError", "ExecutionError", "NetworkPolicyError", "StorageError"}
    declared = {
        name for name, obj in inspect.getmembers(errors, inspect.isclass)
        if issubclass(obj, errors.SelfError) and obj is not errors.SelfError
    }
    assert declared == known
    for name in declared:
        cls = getattr(errors, name)
        status, code = _classify(cls("x"))
        assert status != 500 or code != "error", f"{name} is not mapped"
