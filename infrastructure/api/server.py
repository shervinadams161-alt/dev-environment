"""Unified HTTP API for SELF, on the standard library only.

This is the surface a future agent talks to.  Design decisions that matter:

**No framework.** ``http.server`` with an explicit router is ~400 lines and adds no dependency.  A
framework would buy ergonomics for the *author*; the constraint here is that SELF must install from
PyPI/npm/GitHub alone, and an agent talking JSON does not care what produced it.

**Commands are argv arrays, never shell strings.** ``POST /v1/workspaces/{id}/exec`` takes
``{"argv": ["pytest", "-q"]}`` and passes it straight to the sandboxed runner.  A ``command`` string
would invite ``shell=True`` somewhere below, which is the classic way an isolation layer becomes
decorative.

**Authentication is a bearer token compared in constant time.** If no token is configured the server
refuses to bind on anything but loopback — an unauthenticated API on ``0.0.0.0`` is a remote code
execution service with a JSON front end.

**Errors are structured and never leak internals.** Every failure returns
``{"error": {"code", "message", "details"}}``; unexpected exceptions are logged with a traceback and
returned as a generic 500, because a stack trace in a response body is an information disclosure.

**Exec is synchronous and buffered.** The request returns when the command finishes, with stdout and
stderr capped by ``limits.max_output_bytes``. Streaming (``application/x-ndjson``) is *not* implemented
— an earlier draft of this docstring claimed it was, which is exactly the kind of comment that makes a
codebase lie. It is listed as future work in ``reports/progress.md``.
"""

from __future__ import annotations

import hmac
import json
import re
import threading
import time
import traceback
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Mapping
from urllib.parse import parse_qs, urlparse

from ..core.errors import SelfError
from ..core.logging import get_logger
from ..monitoring.health import HealthReport

log = get_logger("api.server")

API_VERSION = "v1"
MAX_BODY_BYTES_DEFAULT = 262_144

#: ``/v1/workspaces/ws-abc/exec`` -> ``("workspaces", "ws-abc", "exec")``
_SEGMENT = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")


class ApiError(Exception):
    """A failure with an explicit status code and machine-readable code."""

    def __init__(self, status: int, code: str, message: str, **details: Any) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.details = details


@dataclass(slots=True)
class Request:
    method: str
    path: str
    query: Mapping[str, list[str]]
    headers: Mapping[str, str]
    body: bytes
    remote: str = ""

    @property
    def json(self) -> dict[str, Any]:
        if not self.body:
            return {}
        try:
            payload = json.loads(self.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ApiError(400, "invalid_json", f"request body is not valid JSON: {exc}") from exc
        if not isinstance(payload, dict):
            raise ApiError(400, "invalid_body", "request body must be a JSON object")
        return payload

    def query_one(self, name: str, default: str | None = None) -> str | None:
        values = self.query.get(name)
        return values[0] if values else default


@dataclass(slots=True)
class Response:
    status: int = 200
    payload: Any = None
    headers: dict[str, str] = field(default_factory=dict)

    def body(self) -> bytes:
        if self.payload is None:
            return b""
        if isinstance(self.payload, bytes):
            return self.payload
        return (json.dumps(self.payload, separators=(",", ":"), default=str) + "\n").encode("utf-8")

    def content_type(self) -> str:
        if isinstance(self.payload, bytes):
            return self.headers.get("Content-Type", "application/octet-stream")
        return "application/json"


# ---------------------------------------------------------------------------
# Router
# ---------------------------------------------------------------------------

Handler = Callable[[Request, dict[str, str]], Response]


@dataclass(slots=True)
class Route:
    method: str
    pattern: re.Pattern[str]
    handler: Handler
    auth: bool = True

    def match(self, method: str, path: str) -> dict[str, str] | None:
        if method != self.method:
            return None
        match = self.pattern.match(path)
        if match is None:
            return None
        return {k: v for k, v in match.groupdict().items() if v is not None}


class Router:
    def __init__(self) -> None:
        self.routes: list[Route] = []

    def add(self, method: str, path: str, handler: Handler, *, auth: bool = True) -> None:
        # ``{name}`` captures one path segment; this keeps traversal attempts from matching at all.
        regex = "^" + re.sub(r"\{([a-z_]+)\}", r"(?P<\1>[^/]+)", path.rstrip("/")) + "/?$"
        self.routes.append(Route(method, re.compile(regex), handler, auth=auth))

    def resolve(self, method: str, path: str) -> tuple[Handler, dict[str, str], bool]:
        allowed: set[str] = set()
        for route in self.routes:
            params = route.match(method, path)
            if params is not None:
                return route.handler, params, route.auth
            if route.pattern.match(path):
                allowed.add(route.method)
        if allowed:
            raise ApiError(
                405, "method_not_allowed", f"{method} is not allowed on {path}",
                allowed=sorted(allowed),
            )
        raise ApiError(404, "not_found", f"no route for {method} {path}")


# ---------------------------------------------------------------------------
# Server
# ---------------------------------------------------------------------------


class SelfApiServer:
    """Owns the HTTP server thread and the component wiring."""

    def __init__(
        self,
        *,
        manager: Any,
        settings: Any,
        browser: Any | None = None,
        tracer: Any | None = None,
        logs_aggregator: Any | None = None,
        health: Callable[[], HealthReport] | None = None,
        bind: str | None = None,
        port: int | None = None,
        token: str | None = None,
    ) -> None:
        self.manager = manager
        self.settings = settings
        self.browser = browser
        self.tracer = tracer
        self.logs_aggregator = logs_aggregator
        self.health = health
        self.bind = bind or settings.api.bind
        self.port = port if port is not None else settings.api.port
        self.token = token if token is not None else settings.api.token
        self.max_body_bytes = settings.api.max_body_bytes
        self.started_at = time.time()
        self.router = Router()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._register_routes()

    # -- routing ------------------------------------------------------------
    def _register_routes(self) -> None:
        r = self.router
        r.add("GET", "/", self._index, auth=False)
        r.add("GET", "/v1/health", self._health, auth=False)
        r.add("GET", "/v1/version", self._version, auth=False)
        r.add("GET", "/v1/config", self._config)
        r.add("GET", "/v1/workspaces", self._list_workspaces)
        r.add("POST", "/v1/workspaces", self._create_workspace)
        r.add("GET", "/v1/workspaces/{wid}", self._get_workspace)
        r.add("DELETE", "/v1/workspaces/{wid}", self._remove_workspace)
        r.add("POST", "/v1/workspaces/{wid}/start", self._start_workspace)
        r.add("POST", "/v1/workspaces/{wid}/stop", self._stop_workspace)
        r.add("POST", "/v1/workspaces/{wid}/exec", self._exec)
        r.add("POST", "/v1/workspaces/{wid}/snapshot", self._snapshot)
        r.add("GET", "/v1/workspaces/{wid}/snapshots", self._list_snapshots)
        r.add("GET", "/v1/workspaces/{wid}/files", self._read_file)
        r.add("GET", "/v1/workspaces/{wid}/usage", self._usage)
        r.add("POST", "/v1/workspaces/{wid}/toolchain", self._install_toolchain)
        r.add("POST", "/v1/browser", self._browser_run)
        r.add("GET", "/v1/logs", self._logs)
        r.add("GET", "/v1/profiles", self._profiles)

    # -- auth ---------------------------------------------------------------
    def _authorize(self, request: Request) -> None:
        if not self.token:
            return
        header = request.headers.get("authorization", "")
        scheme, _, presented = header.partition(" ")
        if scheme.lower() != "bearer" or not presented:
            raise ApiError(401, "unauthorized", "missing bearer token")
        # compare_digest: length-independent, no early exit on the first differing byte.
        if not hmac.compare_digest(presented.strip(), self.token):
            raise ApiError(401, "unauthorized", "invalid token")

    # -- handlers: meta -----------------------------------------------------
    def _index(self, request: Request, params: dict[str, str]) -> Response:
        """Landing page.

        Without this, opening the API in a browser (or a live preview) returns a JSON
        ``404 no route for GET /``, which looks like the service is down when it is healthy. It is
        generated here rather than served from disk so it cannot drift from the running version.
        """
        uptime = round(time.time() - self.started_at, 1)
        auth = "enabled" if self.token else "disabled (loopback only)"
        endpoints = sorted(
            f"{route.method} {route.pattern.pattern.strip('^$').replace('/?', '')}"
            for route in self.router.routes
        )
        rows = "\n".join(
            f"      <li><code>{_escape_html(line)}</code></li>" for line in endpoints
        )
        html = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SELF API</title>
<style>
  :root {{ color-scheme: dark }}
  body {{ margin: 0; padding: 2.5rem 1.5rem; background: #0b1020; color: #d6e2f0;
         font: 15px/1.6 ui-sans-serif, system-ui, -apple-system, sans-serif; }}
  main {{ max-width: 46rem; margin: 0 auto; }}
  h1 {{ font-size: 1.55rem; margin: 0 0 .25rem; color: #fff; letter-spacing: -.01em; }}
  .sub {{ color: #8b9bb4; margin: 0 0 1.75rem; font-size: .9rem; }}
  .status {{ display: inline-flex; align-items: center; gap: .5rem; padding: .35rem .7rem;
             border-radius: 999px; background: #10251a; color: #7ee787;
             border: 1px solid #1d4a2d; font-size: .82rem; font-weight: 600; }}
  .dot {{ width: .5rem; height: .5rem; border-radius: 50%; background: #7ee787; }}
  dl {{ display: grid; grid-template-columns: max-content 1fr; gap: .35rem 1.25rem;
        margin: 1.5rem 0; font-size: .88rem; }}
  dt {{ color: #8b9bb4; }}
  dd {{ margin: 0; font-variant-numeric: tabular-nums; }}
  h2 {{ font-size: .8rem; text-transform: uppercase; letter-spacing: .08em;
        color: #8b9bb4; margin: 2rem 0 .6rem; font-weight: 600; }}
  ul {{ list-style: none; padding: 0; margin: 0; display: grid; gap: .3rem; }}
  li {{ background: #111a2e; border: 1px solid #1c2740; border-radius: 6px;
        padding: .45rem .7rem; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: .82rem;
          color: #a5d6ff; }}
  a {{ color: #79b8ff; }}
  footer {{ margin-top: 2.5rem; padding-top: 1rem; border-top: 1px solid #1c2740;
            color: #6b7c96; font-size: .8rem; }}
</style>
</head>
<body>
<main>
  <h1>SELF API</h1>
  <p class="sub">isolated AI software-engineering environment</p>
  <p class="status"><span class="dot"></span>running</p>
  <dl>
    <dt>version</dt><dd>v{API_VERSION}</dd>
    <dt>uptime</dt><dd>{uptime}s</dd>
    <dt>execution backend</dt><dd>{_escape_html(_backend_name(self.manager))}</dd>
    <dt>authentication</dt><dd>{auth}</dd>
    <dt>metrics</dt><dd>:9464/metrics (separate port)</dd>
  </dl>
  <h2>Endpoints</h2>
  <ul>
{rows}
  </ul>
  <footer>
    Health: <a href="/v1/health">/v1/health</a> &middot;
    Version: <a href="/v1/version">/v1/version</a><br>
    Drive this API with the <code>self</code> CLI, or read <code>docs/api.md</code>.
  </footer>
</main>
</body>
</html>
"""
        return Response(200, html.encode("utf-8"),
                        {"Content-Type": "text/html; charset=utf-8"})

    def _health(self, request: Request, params: dict[str, str]) -> Response:
        if self.health is None:
            payload = {"status": "ok", "checks": [], "version": API_VERSION}
            return Response(200, payload)
        report = self.health()
        return Response(report.http_status(), report.as_dict())

    def _version(self, request: Request, params: dict[str, str]) -> Response:
        return Response(200, {
            "api": API_VERSION,
            "uptime_s": round(time.time() - self.started_at, 3),
            "python": _python_version(),
            "backend": _backend_name(self.manager),
        })

    def _config(self, request: Request, params: dict[str, str]) -> Response:
        """Effective configuration, with secrets reduced to a presence flag.

        ``settings.to_dict()`` masks ``settings.api.token``, but a token can also arrive as a
        constructor argument. Reporting "no token" while authentication is in fact enforced would
        mislead an operator into thinking the API is open (or vice versa), so the *effective* state is
        reported here and the raw value never is.
        """
        payload = self.settings.to_dict()
        payload["api"] = {
            **payload.get("api", {}),
            "auth_enforced": bool(self.token),
            "token": "[set]" if self.token else None,
            "bind": self.bind,
            "port": self.port,
        }
        return Response(200, {"config": payload})

    # -- handlers: workspaces ----------------------------------------------
    def _list_workspaces(self, request: Request, params: dict[str, str]) -> Response:
        include_removed = request.query_one("include_removed") in {"1", "true", "yes"}
        workspaces = self.manager.list(include_removed=include_removed)
        return Response(200, {"workspaces": [_workspace_dict(w) for w in workspaces]})

    def _create_workspace(self, request: Request, params: dict[str, str]) -> Response:
        from ..workspace_manager.models import WorkspaceSpec

        body = request.json
        spec = WorkspaceSpec(
            name=str(body.get("name") or ""),
            profile=str(body.get("profile") or self.settings.environment_profile),
            memory_mb=body.get("memory_mb"),
            cpu_quota=body.get("cpu_quota"),
            pids_max=body.get("pids_max"),
            description=body.get("description"),
            labels=body.get("labels") or {},
            allow_git_credentials=bool(body.get("allow_git_credentials", False)),
            network=bool(body.get("network", True)),
        )
        workspace = self.manager.create(spec, start=bool(body.get("start", True)))
        return Response(201, {"workspace": _workspace_dict(workspace)})

    def _get_workspace(self, request: Request, params: dict[str, str]) -> Response:
        return Response(200, {"workspace": _workspace_dict(self.manager.resolve(params["wid"]))})

    def _start_workspace(self, request: Request, params: dict[str, str]) -> Response:
        workspace = self.manager.resolve(params["wid"])
        return Response(200, {"workspace": _workspace_dict(self.manager.start(workspace.id))})

    def _stop_workspace(self, request: Request, params: dict[str, str]) -> Response:
        workspace = self.manager.resolve(params["wid"])
        return Response(200, {"workspace": _workspace_dict(self.manager.stop(workspace.id))})

    def _remove_workspace(self, request: Request, params: dict[str, str]) -> Response:
        workspace = self.manager.resolve(params["wid"])
        preserve = request.query_one("preserve_project") in {"1", "true", "yes"}
        removed = self.manager.remove(workspace.id, preserve_project=preserve)
        return Response(200, {"workspace": _workspace_dict(removed)})

    def _exec(self, request: Request, params: dict[str, str]) -> Response:
        body = request.json
        argv = body.get("argv")
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
            raise ApiError(
                400, "invalid_argv",
                "argv must be a non-empty array of strings (a shell string is deliberately not accepted)",
            )
        timeout = body.get("timeout_s")
        if timeout is not None and (not isinstance(timeout, (int, float)) or timeout <= 0):
            raise ApiError(400, "invalid_timeout", "timeout_s must be a positive number")
        env = body.get("env") or {}
        if not isinstance(env, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in env.items()
        ):
            raise ApiError(400, "invalid_env", "env must be an object of string values")

        workspace = self.manager.resolve(params["wid"])
        tracer = self.tracer
        if tracer is not None:
            with tracer.span(
                "api.exec",
                attributes={"workspace": workspace.id, "argv0": argv[0]},
            ) as span:
                result = self.manager.execute(
                    workspace.id, argv,
                    timeout_s=timeout, env=env or None,
                    cwd=str(body.get("cwd") or "/workspace"),
                    stdin=body.get("stdin", "").encode() if body.get("stdin") else None,
                    use_network=bool(body.get("use_network", True)),
                )
                span.set_attribute("exit_code", result.exit_code)
        else:
            result = self.manager.execute(
                workspace.id, argv,
                timeout_s=timeout, env=env or None,
                cwd=str(body.get("cwd") or "/workspace"),
                stdin=body.get("stdin", "").encode() if body.get("stdin") else None,
                use_network=bool(body.get("use_network", True)),
            )
        # 200 even for a non-zero exit code: the request succeeded, the command did not.
        return Response(200, {"execution": _exec_dict(result)})

    def _snapshot(self, request: Request, params: dict[str, str]) -> Response:
        workspace = self.manager.resolve(params["wid"])
        snapshot = self.manager.snapshot(workspace.id, note=request.json.get("note"))
        return Response(201, {"snapshot": snapshot})

    def _list_snapshots(self, request: Request, params: dict[str, str]) -> Response:
        workspace = self.manager.resolve(params["wid"])
        return Response(200, {"snapshots": self.manager.list_snapshots(workspace.id)})

    def _install_toolchain(self, request: Request, params: dict[str, str]) -> Response:
        name = request.json.get("toolchain")
        if not isinstance(name, str) or not _SEGMENT.match(name):
            raise ApiError(400, "invalid_toolchain", "toolchain must be a profile or toolchain name")
        workspace = self.manager.resolve(params["wid"])
        result = self.manager.install_toolchain(workspace.id, name)
        return Response(200, {"toolchain": result})

    def _read_file(self, request: Request, params: dict[str, str]) -> Response:
        """Read a file from the workspace project tree.

        Path handling is the security-relevant part, so it is explicit:

        * The path is resolved **inside** the workspace project directory and the result is checked to
          still be inside it — ``resolve()`` collapses ``..`` and follows symlinks, so a symlink cannot
          be used to walk out. This is a real risk here because the agent can create symlinks.
        * Size is capped so one call cannot pull a multi-gigabyte artifact into memory.
        * Binary content is refused rather than mangled through UTF-8.
        """
        workspace = self.manager.resolve(params["wid"])
        raw = request.query_one("path")
        if not raw:
            raise ApiError(400, "invalid_path", "query parameter 'path' is required")
        if len(raw) > 4096:
            raise ApiError(400, "invalid_path", "path is too long")
        try:
            max_bytes = int(request.query_one("max_bytes", "262144") or 262144)
        except ValueError as exc:
            raise ApiError(400, "invalid_max_bytes", "max_bytes must be an integer") from exc
        max_bytes = max(1, min(max_bytes, 8 * 1024 * 1024))

        handle = self.manager.handle(workspace)
        project = handle.layout.project.resolve()
        try:
            target = (project / raw.lstrip("/")).resolve()
        except OSError as exc:
            raise ApiError(400, "invalid_path", f"cannot resolve path: {exc}") from exc
        # The containment check must happen *after* resolve(), otherwise "a/../../etc/passwd" passes.
        if target != project and project not in target.parents:
            raise ApiError(
                403, "path_outside_workspace",
                "path escapes the workspace project directory",
            )
        if not target.exists():
            raise ApiError(404, "file_not_found", f"no such file: {raw}")
        if not target.is_file():
            raise ApiError(400, "not_a_file", "path is a directory")

        size = target.stat().st_size
        with target.open("rb") as handle_file:
            chunk = handle_file.read(max_bytes)
        try:
            text = chunk.decode("utf-8")
        except UnicodeDecodeError:
            raise ApiError(
                415, "binary_file",
                "file is not UTF-8 text; use exec with a tool (base64, xxd) to inspect it",
                size=size,
            ) from None
        return Response(200, {
            "path": raw,
            "size": size,
            "read_bytes": len(chunk),
            "truncated": size > len(chunk),
            "content": text,
        })

    def _usage(self, request: Request, params: dict[str, str]) -> Response:
        """Live resource usage from cgroup v2, plus configured limits.

        Reports the *configured* limit and the *observed* usage side by side, because the two diverging
        is exactly how the N-15 bug hid: a limit that is set but not applied looks identical to a limit
        that is set and enforced unless you can see the consumption climbing.
        """
        workspace = self.manager.resolve(params["wid"])
        cgroups = getattr(getattr(self.manager, "runtime", None), "cgroups", None)
        usage: dict[str, Any] = {
            "workspace": workspace.id,
            "limits": {
                "memory_mb": getattr(workspace, "memory_mb", None),
                "cpu_quota": getattr(workspace, "cpu_quota", None),
                "pids_max": getattr(workspace, "pids_max", None),
            },
            "observed": None,
        }
        if cgroups is not None:
            try:
                stats = cgroups.stats(workspace.id)
            except Exception as exc:  # pragma: no cover - cgroup may be gone
                usage["error"] = f"{type(exc).__name__}: {exc}"
            else:
                usage["observed"] = {
                    "memory_current_bytes": stats.memory_current,
                    "memory_peak_bytes": stats.memory_peak,
                    "memory_max_bytes": stats.memory_max,
                    "pids_current": stats.pids_current,
                    "oom_kills": stats.oom_kills,
                    "cpu_usage_usec": stats.cpu_usage_usec,
                }
                # Make the failure mode legible instead of requiring arithmetic.
                if stats.memory_peak == 0:
                    usage["warning"] = (
                        "memory_peak is 0: this workspace has not run anything since the cgroup was "
                        "created, or its payload is not in the cgroup (see reports/implementation-notes.md N-15)"
                    )
        return Response(200, usage)

    # -- handlers: browser, logs, profiles ---------------------------------
    def _browser_run(self, request: Request, params: dict[str, str]) -> Response:
        if self.browser is None:
            raise ApiError(503, "browser_unavailable", "browser automation is not configured")
        body = request.json
        url = body.get("url")
        if not isinstance(url, str) or not url:
            raise ApiError(400, "invalid_url", "url is required")
        workspace = self.manager.resolve(str(body.get("workspace") or ""))
        result = self.browser.run(
            workspace.id, url,
            mode=str(body.get("mode") or "screenshot"),
            full_page=bool(body.get("full_page", False)),
            timeout_s=body.get("timeout_s"),
            eval_script=body.get("eval_script") if isinstance(body.get("eval_script"), str) else None,
        )
        return Response(200 if result.ok else 502, {"browser": result.as_dict()})

    def _logs(self, request: Request, params: dict[str, str]) -> Response:
        if self.logs_aggregator is None:
            raise ApiError(503, "logs_unavailable", "log aggregation is not configured")
        try:
            limit = int(request.query_one("limit", "200") or 200)
        except ValueError as exc:
            raise ApiError(400, "invalid_limit", "limit must be an integer") from exc
        records = self.logs_aggregator.search(
            query=request.query_one("query"),
            level=request.query_one("level"),
            workspace=request.query_one("workspace"),
            limit=limit,
            include_raw=request.query_one("raw") in {"1", "true", "yes"},
        )
        return Response(200, {"records": records, "count": len(records)})

    def _profiles(self, request: Request, params: dict[str, str]) -> Response:
        names = sorted(p.parent.name for p in profiles_dir(self.settings).glob("*/profile.toml"))
        return Response(200, {"profiles": names, "count": len(names)})

    # -- lifecycle ----------------------------------------------------------
    def make_handler(self) -> type[BaseHTTPRequestHandler]:
        server = self

        # Per-IP rate limiting (report S-8): a fixed window of `RATE_LIMIT` requests per 60 s per
        # source address.  The API is intended for a local agent, so this only needs to blunt
        # runaway clients and credential brute force, not shape legitimate traffic.
        RATE_LIMIT = 600
        rate_lock = threading.Lock()
        rate_buckets: dict[str, list[float]] = {}

        def rate_allow(ip: str) -> bool:
            now = time.monotonic()
            with rate_lock:
                if len(rate_buckets) > 4096:  # bound memory: drop state wholesale when flooded
                    rate_buckets.clear()
                bucket = rate_buckets.setdefault(ip, [])
                cutoff = now - 60.0
                bucket[:] = [t for t in bucket if t > cutoff]
                if len(bucket) >= RATE_LIMIT:
                    return False
                bucket.append(now)
                return True

        class Handler(BaseHTTPRequestHandler):
            server_version = "SELF-api/1"
            sys_version = ""
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                log.debug("access", extra={"event": "api.access", "msg": fmt % args})

            def setup(self) -> None:  # noqa: D102
                super().setup()
                # Bound how long a client may hold a connection open mid-request (report S-8).
                self.connection.settimeout(30.0)

            def _read_body(self) -> bytes:
                length_header = self.headers.get("content-length")
                if not length_header:
                    return b""
                try:
                    length = int(length_header)
                except ValueError as exc:
                    raise ApiError(400, "invalid_length", "invalid Content-Length") from exc
                if length > server.max_body_bytes:
                    raise ApiError(
                        413, "body_too_large",
                        f"request body exceeds {server.max_body_bytes} bytes",
                    )
                return self.rfile.read(length)

            def _dispatch(self) -> None:
                started = time.perf_counter()
                parsed = urlparse(self.path)
                path = parsed.path.rstrip("/") or "/"
                remote_ip = self.client_address[0] if self.client_address else ""
                if not rate_allow(remote_ip):
                    response = _error_response(
                        429, "rate_limited", "too many requests; slow down"
                    )
                    self._send(response)
                    log.warning(
                        "request rate limited",
                        extra={"event": "api.rate_limited", "method": self.command,
                               "path": path, "remote": remote_ip},
                    )
                    return
                request = Request(
                    method=self.command,
                    path=path,
                    query=parse_qs(parsed.query),
                    headers={k.lower(): v for k, v in self.headers.items()},
                    body=b"",
                    remote=self.client_address[0] if self.client_address else "",
                )
                try:
                    handler, params, needs_auth = server.router.resolve(self.command, path)
                    if needs_auth:
                        server._authorize(request)
                    request.body = self._read_body()
                    response = handler(request, params)
                except ApiError as exc:
                    response = _error_response(exc.status, exc.code, exc.message, exc.details)
                except SelfError as exc:
                    status, code = _classify(exc)
                    response = _error_response(status, code, str(exc), getattr(exc, "details", {}))
                except Exception as exc:  # noqa: BLE001 - boundary: log, do not leak
                    log.error(
                        "unhandled api error",
                        extra={
                            "event": "api.error",
                            "path": path,
                            "error": f"{type(exc).__name__}: {exc}",
                            "traceback": traceback.format_exc()[-2000:],
                        },
                    )
                    response = _error_response(
                        500, "internal_error", "internal error; see server logs"
                    )
                self._send(response)
                log.info(
                    "request",
                    extra={
                        "event": "api.request",
                        "method": self.command,
                        "path": path,
                        "status": response.status,
                        "duration_ms": round((time.perf_counter() - started) * 1000, 2),
                    },
                )

            def _send(self, response: Response) -> None:
                body = response.body()
                self.send_response(response.status)
                self.send_header("Content-Type", response.content_type())
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                for key, value in response.headers.items():
                    self.send_header(key, value)
                self.end_headers()
                if self.command != "HEAD" and body:
                    self.wfile.write(body)

            # Every verb funnels through one dispatcher so auth, limits and error mapping cannot be
            # forgotten for a new route.
            def do_GET(self) -> None:  # noqa: N802
                self._dispatch()

            def do_POST(self) -> None:  # noqa: N802
                self._dispatch()

            def do_DELETE(self) -> None:  # noqa: N802
                self._dispatch()

            def do_HEAD(self) -> None:  # noqa: N802
                self._dispatch()

        return Handler

    def start(self) -> "SelfApiServer":
        if not self.token and self.bind not in {"127.0.0.1", "::1", "localhost"}:
            raise ApiError(
                500, "insecure_bind",
                "refusing to bind a non-loopback address without api.token configured",
            )
        server = ThreadingHTTPServer((self.bind, self.port), self.make_handler())
        server.daemon_threads = True
        self._server = server
        self._thread = threading.Thread(
            target=server.serve_forever, name="self-api",
            kwargs={"poll_interval": 0.2}, daemon=True,
        )
        self._thread.start()
        host, port = self.address
        log.info("api listening", extra={"event": "api.started", "bind": host, "port": port,
                                         "auth": bool(self.token)})
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None
        log.info("api stopped", extra={"event": "api.stopped"})

    @property
    def address(self) -> tuple[str, int]:
        if self._server is not None:
            host, port = self._server.server_address[:2]
            return str(host), int(port)
        return self.bind, self.port

    def __enter__(self) -> "SelfApiServer":
        return self.start()

    def __exit__(self, *exc: Any) -> None:
        self.stop()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _error_response(status: int, code: str, message: str, details: Any = None) -> Response:
    payload: dict[str, Any] = {"error": {"code": code, "message": message}}
    if details:
        payload["error"]["details"] = details
    return Response(status, payload)


def _classify(exc: SelfError) -> tuple[int, str]:
    """Map SELF's exception hierarchy onto HTTP status codes without importing every class."""
    name = type(exc).__name__
    mapping = {
        "ValidationError": (400, "validation_error"),
        "ConfigError": (500, "config_error"),
        "NotFoundError": (404, "not_found"),
        "ConflictError": (409, "conflict"),
        "PermissionDeniedError": (403, "forbidden"),
        "UnavailableError": (503, "unavailable"),
        # Hitting limits.max_concurrent or a cgroup limit is a client-visible capacity signal, not a
        # server fault: 429 tells an agent to retry later instead of treating SELF as broken.
        "ResourceExhaustedError": (429, "resource_exhausted"),
        "NetworkPolicyError": (403, "network_policy"),
        "SandboxError": (500, "sandbox_error"),
        "ExecutionError": (500, "execution_error"),
        "StorageError": (500, "storage_error"),
    }
    return mapping.get(name, (500, "error"))


def _workspace_dict(workspace: Any) -> dict[str, Any]:
    state = getattr(workspace, "state", None)
    return {
        "id": workspace.id,
        "name": workspace.name,
        "profile": workspace.profile,
        "state": getattr(state, "value", str(state)),
        "created_at": getattr(workspace, "created_at", None),
        "updated_at": getattr(workspace, "updated_at", None),
        "memory_mb": getattr(workspace, "memory_mb", None),
        "cpu_quota": getattr(workspace, "cpu_quota", None),
        "pids_max": getattr(workspace, "pids_max", None),
        "netns": getattr(workspace, "netns", None),
        "last_error": getattr(workspace, "last_error", None),
    }


def _exec_dict(result: Any) -> dict[str, Any]:
    return {
        "exec_id": getattr(result, "exec_id", None),
        "exit_code": getattr(result, "exit_code", None),
        "timed_out": getattr(result, "timed_out", False),
        "oom_killed": getattr(result, "oom_killed", False),
        "duration_ms": getattr(result, "duration_ms", None),
        "stdout": getattr(result, "stdout", ""),
        "stderr": getattr(result, "stderr", ""),
        "truncated": getattr(result, "truncated", False),
    }


def profiles_dir(settings: Any) -> Path:
    """Locate ``environments/`` without assuming a CWD.

    ``PathsConfig`` deliberately contains only runtime state paths (nothing under ``var/`` should be
    derived from where the process was started), so the repository's profile directory is resolved
    from ``config_dir`` — ``<repo>/configs`` -> ``<repo>/environments`` — with a CWD fallback.
    """
    candidate = Path(settings.paths.config_dir).parent / "environments"
    if candidate.is_dir():
        return candidate
    return Path("environments")


def _backend_name(manager: Any) -> str:
    """``backend_name`` is a method on the manager but an attribute on some backends."""
    value = getattr(manager, "backend_name", None)
    return str(value() if callable(value) else (value or "namespace"))


def _escape_html(value: Any) -> str:
    """Minimal HTML escaping. Used for text interpolated into the landing page."""
    return (
        str(value).replace("&", "&amp;").replace("<", "&lt;")
        .replace(">", "&gt;").replace('"', "&quot;")
    )


def _python_version() -> str:
    import platform

    return platform.python_version()


__all__ = [
    "API_VERSION",
    "ApiError",
    "Request",
    "Response",
    "Route",
    "Router",
    "SelfApiServer",
    "profiles_dir",
]
