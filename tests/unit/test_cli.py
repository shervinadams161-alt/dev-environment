"""Tests for the ``self`` CLI.

The argv-splitting behaviour is tested directly because it is the one place where the CLI can silently
corrupt what the user asked for: ``exec`` forwards a command verbatim, and getting that wrong either
drops flags or passes them to the wrong process.
"""

from __future__ import annotations

import json

import pytest

from infrastructure.api import cli


class FakeClient:
    """Records the request instead of sending it."""

    last: dict[str, object] = {}

    def __init__(self, base_url: str = "", token: str | None = None, timeout: float = 0.0) -> None:
        FakeClient.last = {"base_url": base_url, "token": token, "timeout": timeout}

    def call(self, method: str, path: str, body: object = None):
        FakeClient.last.update({"method": method, "path": path, "body": body})
        return 200, {"execution": {"stdout": "out\n", "stderr": "", "exit_code": 0, "timed_out": False}}


@pytest.fixture()
def captured(monkeypatch: pytest.MonkeyPatch) -> type[FakeClient]:
    monkeypatch.setattr(cli, "Client", FakeClient)
    return FakeClient


# ---------------------------------------------------------------------------
# argv handling
# ---------------------------------------------------------------------------


def test_exec_splits_self_flags_from_the_command(captured, monkeypatch) -> None:
    monkeypatch.setattr(cli, "cmd_exec", _spy := _make_spy())
    cli.main(["exec", "ws-1", "--timeout", "2", "--", "sleep", "20"])
    assert _spy.seen == {
        "ref": "ws-1",
        "argv": ["sleep", "20"],
        "timeout": 2.0,
        "cwd": "/workspace",
        "no_network": False,
    }


def test_exec_forwards_dash_flags_to_the_command_untouched(captured, monkeypatch) -> None:
    """``head -5`` must reach the command; ``-5`` is not a SELF flag."""
    monkeypatch.setattr(cli, "cmd_exec", spy := _make_spy())
    cli.main(["exec", "ws-1", "--", "head", "-5", "file"])
    assert spy.seen["argv"] == ["head", "-5", "file"]
    assert spy.seen["timeout"] is None


def test_exec_honours_cwd_and_no_network(captured, monkeypatch) -> None:
    monkeypatch.setattr(cli, "cmd_exec", spy := _make_spy())
    cli.main(["exec", "ws-1", "--cwd", "/tmp", "--no-network", "--", "ls"])
    assert spy.seen["cwd"] == "/tmp"
    assert spy.seen["no_network"] is True


def test_exec_requires_a_command(captured) -> None:
    """No command is a usage error (exit 2), not a successful no-op."""
    assert cli.main(["exec", "ws-1", "--"]) == 2


def test_exec_body_is_an_argv_array_never_a_string(captured) -> None:
    cli.main(["exec", "ws-1", "--", "ls", "-la"])
    body = captured.last["body"]
    assert isinstance(body, dict)
    assert body["argv"] == ["ls", "-la"]
    assert "command" not in body


# ---------------------------------------------------------------------------
# global options in any position
# ---------------------------------------------------------------------------


def test_global_options_are_accepted_before_or_after_the_subcommand(captured) -> None:
    """``--token`` is a credential; users should not have to know where argparse binds it."""
    for argv in (
        ["workspaces", "list", "--token", "t0ken"],
        ["workspaces", "--token", "t0ken", "list"],
        ["--token", "t0ken", "workspaces", "list"],
        ["workspaces", "list", "--token=t0ken"],
    ):
        assert cli.main(argv) == 0, argv
        assert captured.last["token"] == "t0ken", argv


def test_global_option_hoisting_keeps_the_command_positional(captured, monkeypatch) -> None:
    """Hoisting must not let an option value be mistaken for the subcommand."""
    monkeypatch.setattr(cli, "cmd_exec", spy := _make_spy())
    cli.main(["exec", "ws-1", "--token", "t0ken", "--", "ls", "-la"])
    assert spy.seen["ref"] == "ws-1"
    assert spy.seen["argv"] == ["ls", "-la"]
    assert captured.last["token"] == "t0ken"


def test_hoist_helper_splits_options_from_arguments() -> None:
    name, hoisted, rest = cli._hoist_global_options(
        ["workspaces", "list", "--url", "http://x", "--token", "t", "--limit", "5"]
    )
    assert name == "workspaces"
    assert hoisted == ["--url", "http://x", "--token", "t"]
    assert rest == ["workspaces", "list", "--limit", "5"]


# ---------------------------------------------------------------------------
# exit codes
# ---------------------------------------------------------------------------


def test_exec_propagates_the_command_exit_code(captured, monkeypatch) -> None:
    class Failing(FakeClient):
        def call(self, method, path, body=None):
            return 200, {"execution": {"stdout": "", "stderr": "boom", "exit_code": 7,
                                       "timed_out": False}}

    monkeypatch.setattr(cli, "Client", Failing)
    assert cli.main(["exec", "ws-1", "--", "false"]) == 7


def test_exec_timeout_is_a_failure_exit(captured, monkeypatch) -> None:
    class TimedOut(FakeClient):
        def call(self, method, path, body=None):
            return 200, {"execution": {"stdout": "", "stderr": "", "exit_code": None,
                                       "timed_out": True}}

    monkeypatch.setattr(cli, "Client", TimedOut)
    assert cli.main(["exec", "ws-1", "--timeout", "1", "--", "sleep", "9"]) == 1


def test_unreachable_server_is_a_failure_not_a_success(captured) -> None:
    """A CLI that exits 0 when it could not reach the server breaks every script using it."""

    class Unreachable:
        def __init__(self, *a, **k):
            pass

        def call(self, method, path, body=None):
            return 0, {"error": {"code": "unreachable", "message": "connection refused"}}

    cli.Client = Unreachable  # type: ignore[misc]
    try:
        assert cli.main(["version"]) == 1
    finally:
        cli.Client = FakeClient  # type: ignore[misc]


def test_http_error_returns_nonzero(captured, monkeypatch) -> None:
    class NotFound(FakeClient):
        def call(self, method, path, body=None):
            return 404, {"error": {"code": "not_found", "message": "gone"}}

    monkeypatch.setattr(cli, "Client", NotFound)
    assert cli.main(["workspaces", "get", "ws-nope"]) == 1


# ---------------------------------------------------------------------------
# parser
# ---------------------------------------------------------------------------


def test_parser_requires_a_subcommand() -> None:
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args([])


def test_browser_and_logs_accept_expected_flags() -> None:
    parser = cli.build_parser()
    browser = parser.parse_args(["browser", "--workspace", "ws-1", "https://x", "--mode", "html"])
    assert browser.mode == "html"
    logs = parser.parse_args(["logs", "--limit", "5", "--level", "ERROR"])
    assert (logs.limit, logs.level) == (5, "ERROR")


def _make_spy():
    class Spy:
        def __init__(self) -> None:
            self.seen: dict[str, object] = {}

        def __call__(self, args) -> int:
            self.seen = {
                "ref": args.ref,
                "argv": args.argv,
                "timeout": args.timeout,
                "cwd": args.cwd,
                "no_network": getattr(args, "no_network_exec", None),
            }
            return 0

    return Spy()
