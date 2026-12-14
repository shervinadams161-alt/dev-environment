"""``self`` — the command-line interface.

Two modes, deliberately separated:

* **Local mode** (``self serve``, ``self doctor``) — builds the components in-process.  Use it to run a
  SELF instance.
* **Client mode** (everything else) — talks HTTP to a running instance using ``--url`` /
  ``SELF_API_URL`` / ``--token`` / ``SELF_API_TOKEN``.  An agent driving SELF should use this, because it
  is the same surface a remote caller uses, so a bug cannot hide behind an in-process shortcut.

Exit codes are meaningful (0 ok, 1 failure, 2 usage) so this is safe to use in scripts.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Sequence

DEFAULT_URL = "http://127.0.0.1:8420"


# ---------------------------------------------------------------------------
# HTTP client
# ---------------------------------------------------------------------------


class Client:
    """Minimal API client.  Surfaces the server's structured error messages verbatim."""

    def __init__(self, base_url: str = DEFAULT_URL, token: str | None = None,
                 timeout: float = 300.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def call(self, method: str, path: str, body: Any = None) -> tuple[int, Any]:
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Content-Type": "application/json"} if data else {}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        request = urllib.request.Request(
            f"{self.base_url}{path}", data=data, method=method, headers=headers
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return response.status, json.loads(response.read() or b"{}")
        except urllib.error.HTTPError as exc:
            try:
                return exc.code, json.loads(exc.read() or b"{}")
            except json.JSONDecodeError:
                return exc.code, {"error": {"code": "http_error", "message": str(exc)}}
        except urllib.error.URLError as exc:
            return 0, {
                "error": {
                    "code": "unreachable",
                    "message": f"cannot reach SELF at {self.base_url}: {exc.reason}",
                }
            }


# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------


def _print_json(payload: Any) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True, default=str))


def _fail(code: int, message: str) -> int:
    print(f"self: {message}", file=sys.stderr)
    return code


def _result(status: int, payload: Any, *, quiet: bool = False) -> int:
    """Print a response and derive the exit code from the HTTP status."""
    if status == 0:
        error = payload.get("error", {})
        return _fail(1, error.get("message", "request failed"))
    if not quiet:
        _print_json(payload)
    if status >= 400:
        error = payload.get("error", {})
        print(f"self: {error.get('code')}: {error.get('message')}", file=sys.stderr)
        return 1
    return 0


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


def cmd_serve(args: argparse.Namespace) -> int:
    """Run API + metrics + egress gateway in one process."""
    from ..api import build_api, build_metrics

    api = build_api(port=args.port, bind=args.bind, start_gateway=not args.no_network)
    metrics = None
    if args.metrics_port:
        metrics = build_metrics(api.settings, api.manager, port=args.metrics_port,
                                bind=args.metrics_bind)
        metrics.start()
    api.start()
    host, port = api.address
    print(f"SELF api   http://{host}:{port}", flush=True)
    if metrics is not None:
        mhost, mport = metrics.address
        print(f"SELF metrics http://{mhost}:{mport}/metrics", flush=True)
    print(f"workspaces  {api.settings.paths.workspaces}", flush=True)
    print("press ctrl-c to stop", flush=True)
    try:
        import threading

        threading.Event().wait()
    except KeyboardInterrupt:
        print("\nshutting down", flush=True)
    finally:
        api.stop()
        if metrics is not None:
            metrics.stop()
        gateway = getattr(api, "gateway", None)
        if gateway is not None:
            gateway.stop()
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    """Run every health check in-process and print a verdict."""
    from ..api import build_api

    api = build_api(start_gateway=not args.no_network, port=0)
    try:
        report = api.health() if api.health else None
        if report is None:
            return _fail(1, "no health checks configured")
        for check in report.checks:
            marker = {"ok": "ok  ", "degraded": "warn", "failing": "FAIL"}[check.status.value]
            print(f"[{marker}] {check.name:14} {check.detail}")
        print(f"\noverall: {report.status.value}")
        return 0 if report.status.value != "failing" else 1
    finally:
        gateway = getattr(api, "gateway", None)
        if gateway is not None:
            gateway.stop()


def cmd_version(args: argparse.Namespace) -> int:
    return _result(*Client(args.url, args.token, timeout=10).call("GET", "/v1/version"))


def cmd_health(args: argparse.Namespace) -> int:
    status, payload = Client(args.url, args.token, timeout=10).call("GET", "/v1/health")
    if status and payload.get("checks"):
        for check in payload["checks"]:
            print(f"{check['status']:9} {check['name']:14} {check['detail']}")
        print(f"\noverall: {payload.get('status')}")
        return 0 if status < 400 else 1
    return _result(status, payload)


def cmd_workspaces(args: argparse.Namespace) -> int:
    if args.sub == "list":
        return _result(*Client(args.url, args.token).call("GET", "/v1/workspaces"))
    if args.sub == "create":
        body: dict[str, Any] = {"name": args.name}
        if args.profile:
            body["profile"] = args.profile
        if args.memory_mb:
            body["memory_mb"] = args.memory_mb
        if args.cpu_quota:
            body["cpu_quota"] = args.cpu_quota
        return _result(*Client(args.url, args.token).call("POST", "/v1/workspaces", body))
    if args.sub == "get":
        return _result(*Client(args.url, args.token).call("GET", f"/v1/workspaces/{args.ref}"))
    if args.sub == "rm":
        return _result(
            *Client(args.url, args.token).call(
                "DELETE", f"/v1/workspaces/{args.ref}"
                + ("?preserve_project=1" if args.keep_files else "")
            )
        )
    return _fail(2, "unknown workspaces subcommand")


def cmd_exec(args: argparse.Namespace) -> int:
    """``self exec <ref> -- <argv...>`` — note the ``--``: no shell string is accepted."""
    if not args.argv:
        return _fail(2, "no command given; usage: self exec <ref> -- <command> [args...]")
    body: dict[str, Any] = {"argv": args.argv, "cwd": args.cwd}
    if args.timeout:
        body["timeout_s"] = args.timeout
    if args.no_network_exec:
        body["use_network"] = False
    status, payload = Client(args.url, args.token, timeout=args.timeout or 300).call(
        "POST", f"/v1/workspaces/{args.ref}/exec", body
    )
    execution = payload.get("execution") if payload else None
    if execution:
        sys.stdout.write(execution.get("stdout") or "")
        sys.stderr.write(execution.get("stderr") or "")
        if execution.get("timed_out"):
            print(f"self: timed out after {args.timeout}s", file=sys.stderr)
            return 1
        return 0 if execution.get("exit_code") == 0 else (execution.get("exit_code") or 1)
    return _result(status, payload)


def cmd_browser(args: argparse.Namespace) -> int:
    # `self browser install` provisions the in-workspace Chromium runtime (the message emitted by
    # browser/provision.py when a workspace has no browser).  It is local, not an API call.
    if args.target_url == "install":
        from ..browser.provision import install as provision_install
        from ..core.config import get_settings

        settings = get_settings()
        result = provision_install(settings.paths.images, force=bool(args.force))
        print(json.dumps(result if isinstance(result, dict) else getattr(result, "__dict__", str(result)),
                         indent=2, default=str))
        return 0
    if not args.workspace:
        print("error: --workspace is required (except for `self browser install`)", file=sys.stderr)
        return 2
    body: dict[str, Any] = {
        "workspace": args.workspace,
        "url": args.target_url,
        "mode": args.mode,
        "full_page": args.full_page,
    }
    return _result(*Client(args.url, args.token, timeout=180).call("POST", "/v1/browser", body))


def cmd_logs(args: argparse.Namespace) -> int:
    query = f"?limit={args.limit}"
    if args.level:
        query += f"&level={args.level}"
    if args.workspace:
        query += f"&workspace={args.workspace}"
    if args.raw:
        query += "&raw=1"
    status, payload = Client(args.url, args.token).call("GET", f"/v1/logs{query}")
    if status == 200:
        for record in payload.get("records", []):
            print(f"{record['ts']} {record['level']:8} {record['source']:24} {record['message']}")
        return 0
    return _result(status, payload)


def cmd_snapshot(args: argparse.Namespace) -> int:
    if args.sub == "list":
        return _result(
            *Client(args.url, args.token).call("GET", f"/v1/workspaces/{args.ref}/snapshots")
        )
    return _result(
        *Client(args.url, args.token).call(
            "POST", f"/v1/workspaces/{args.ref}/snapshot", {"note": args.note}
        )
    )


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    def common(parser: argparse.ArgumentParser, *, needs_server: bool = True) -> None:
        if needs_server:
            parser.add_argument(
                "--url", default=os.environ.get("SELF_API_URL", DEFAULT_URL),
                help=f"API base URL (default {DEFAULT_URL}, env SELF_API_URL)",
            )
            parser.add_argument(
                "--token", default=os.environ.get("SELF_API_TOKEN"),
                help="bearer token (env SELF_API_TOKEN)",
            )

    parser = argparse.ArgumentParser(
        prog="self",
        description="SELF — isolated AI software-engineering environment",
        epilog="Run 'self doctor' to check every subsystem. Run 'self serve' to start a server.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    serve = subparsers.add_parser("serve", help="run the API and metrics endpoints")
    # No default here on purpose: a hardcoded default silently overrode `api.bind` in
    # configs/self.toml, so the configured value could never take effect. None means "use config".
    serve.add_argument("--bind", default=None, help="override api.bind from configs/self.toml")
    serve.add_argument("--port", type=int, default=None, help="default from configs/self.toml")
    serve.add_argument("--metrics-port", type=int, default=9464)
    serve.add_argument("--metrics-bind", default="0.0.0.0")
    serve.add_argument("--no-network", action="store_true", help="do not start the egress gateway")
    serve.set_defaults(func=cmd_serve)

    doctor = subparsers.add_parser("doctor", help="run all health checks in-process")
    doctor.add_argument("--no-network", action="store_true")
    doctor.set_defaults(func=cmd_doctor)

    version = subparsers.add_parser("version", help="show API version and backend")
    common(version)
    version.set_defaults(func=cmd_version)

    health = subparsers.add_parser("health", help="query the health endpoint")
    common(health)
    health.set_defaults(func=cmd_health)

    workspaces = subparsers.add_parser("workspaces", help="manage workspaces")
    common(workspaces)
    workspace_sub = workspaces.add_subparsers(dest="sub", required=True)
    listing = workspace_sub.add_parser("list")
    listing.set_defaults(func=cmd_workspaces, sub="list")
    create = workspace_sub.add_parser("create")
    create.add_argument("name")
    create.add_argument("--profile")
    create.add_argument("--memory-mb", type=int)
    create.add_argument("--cpu-quota", type=float)
    create.set_defaults(func=cmd_workspaces, sub="create")
    get = workspace_sub.add_parser("get")
    get.add_argument("ref")
    get.set_defaults(func=cmd_workspaces, sub="get")
    remove = workspace_sub.add_parser("rm")
    remove.add_argument("ref")
    remove.add_argument("--keep-files", action="store_true")
    remove.set_defaults(func=cmd_workspaces, sub="rm")

    execute = subparsers.add_parser(
        "exec", help="run a command in a workspace",
        usage="self exec <ref> [--timeout S] [--cwd DIR] [--no-network] -- <command> [args...]",
        description=(
            "Everything after '--' is passed to the sandbox as an argv array, verbatim. "
            "There is no shell: 'self exec ws-1 -- ls -la' runs ls with the argument -la."
        ),
    )
    common(execute)
    execute.add_argument("ref")
    # Deliberately NOT argparse.REMAINDER: REMAINDER captures the flags that follow the positional
    # (`--timeout 2` became part of the command), so exec options silently stopped working.
    execute.add_argument("--timeout", type=float)
    execute.add_argument("--cwd", default="/workspace")
    execute.add_argument("--no-network", action="store_true", dest="no_network_exec")
    execute.set_defaults(func=cmd_exec)

    browser = subparsers.add_parser("browser", help="screenshot a URL from inside a workspace")
    common(browser)
    # `install` provisions the browser runtime locally; any other value is the URL to capture.
    # dest is `target_url` so it cannot collide with common()'s `--url` (API base URL).
    browser.add_argument("target_url", metavar="url|install")
    browser.add_argument("--workspace", default=None)
    browser.add_argument("--mode", default="screenshot",
                         choices=["screenshot", "html", "console"])
    browser.add_argument("--full-page", action="store_true")
    browser.add_argument("--force", action="store_true",
                         help="with `install`: re-provision even if files exist")
    browser.set_defaults(func=cmd_browser)

    logs = subparsers.add_parser("logs", help="query aggregated logs")
    common(logs)
    logs.add_argument("--limit", type=int, default=50)
    logs.add_argument("--level")
    logs.add_argument("--workspace")
    logs.add_argument("--raw", action="store_true", help="include raw command output")
    logs.set_defaults(func=cmd_logs)

    snapshot = subparsers.add_parser("snapshot", help="snapshot or list snapshots")
    common(snapshot)
    snapshot_sub = snapshot.add_subparsers(dest="sub", required=True)
    take = snapshot_sub.add_parser("create")
    take.add_argument("ref")
    take.add_argument("--note")
    take.set_defaults(func=cmd_snapshot, sub="create")
    rows = snapshot_sub.add_parser("list")
    rows.add_argument("ref")
    rows.set_defaults(func=cmd_snapshot, sub="list")

    return parser


#: Global options that may appear anywhere on the command line.
_GLOBAL_OPTS = ("--url", "--token")

#: Subcommands that take a further subcommand, so a global option must go after both words.
_NESTED_SUBCOMMANDS = frozenset({"workspaces", "snapshot"})


def _hoist_global_options(argv: list[str]) -> tuple[str | None, list[str], list[str]]:
    """Move ``--url``/``--token`` (and their values) to the front of ``argv``.

    argparse attaches options to the subparser they follow, so ``self workspaces list --token T``
    failed with "unrecognized arguments" while ``self workspaces --token T list`` worked. Users should
    not have to know where argparse draws that line, especially when the value is a credential that
    usually comes from the environment.
    """
    hoisted: list[str] = []
    rest: list[str] = []
    index = 0
    while index < len(argv):
        token = argv[index]
        if token in _GLOBAL_OPTS and index + 1 < len(argv):
            hoisted.extend([token, argv[index + 1]])
            index += 2
            continue
        if any(token.startswith(option + "=") for option in _GLOBAL_OPTS):
            hoisted.append(token)
        else:
            rest.append(token)
        index += 1
    # The subcommand must stay first; options are inserted immediately after it (and after the nested
    # subcommand, when there is one) because that is where argparse binds global options.
    if not rest:
        return None, hoisted, rest
    return rest[0], hoisted, rest


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    raw = list(argv if argv is not None else sys.argv[1:])
    # Split at the first bare '--': everything before is SELF's own arguments, everything after is the
    # command to run. This keeps `--timeout` working while still forwarding '-' flags untouched.
    command: list[str] = []
    if raw and raw[0] == "exec" and "--" in raw:
        split = raw.index("--")
        raw, command = raw[:split], raw[split + 1 :]
    command_name, hoisted, raw = _hoist_global_options(raw)
    if hoisted and command_name is not None:
        # Insert the global options directly after the subcommand (and any nested subcommand) so
        # argparse binds them to the parser that declares them, wherever the user typed them.
        insert_at = 1
        # A nested subcommand (e.g. "workspaces list") is a bare word right after the command name.
        if len(raw) > 1 and raw[1] in _NESTED_SUBCOMMANDS:
            insert_at = 2
        raw = raw[:insert_at] + hoisted + raw[insert_at:]
    args = parser.parse_args(raw)
    if hasattr(args, "func") and args.func is cmd_exec:
        args.argv = command
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        return 130
    except Exception as exc:  # noqa: BLE001 - top-level boundary
        return _fail(1, f"{type(exc).__name__}: {exc}")


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
