# SELF API reference

Base URL: `http://127.0.0.1:8420` (configurable via `api.bind` / `api.port`, env `SELF_API_BIND` /
`SELF_API_PORT`).

The API is a thin JSON surface over the workspace manager, execution runtime, egress gateway, browser
controller, log aggregator and health checks. Everything an agent can do, it does through these
endpoints — there is no privileged in-process shortcut, so a defect cannot hide behind one.

---

## Route inventory

**19 routes** are registered in `infrastructure/api/server.py`. The count is exact and its scope is
defined here so it cannot be read two ways:

| Included | Count |
|---|---|
| `GET /` — the HTML landing page | 1 |
| `/v1/*` endpoints | 18 |
| **Total registered routes** | **19** |

Public (no token): `GET /`, `GET /v1/health`, `GET /v1/version`. Everything else requires the bearer
token.

`GET /v1/health` and `GET /v1/version` are included in the 19. **Metrics are not**: Prometheus exposition
is served on a separate port (`9464`) by `infrastructure/monitoring/`, not by this router. Counting it
here would make the number describe two servers.

This section exists because the count appeared in three documents with three different meanings. Any
future change to the router must update this table; `.github/workflows/validate.yml` fails if a
documented route is missing from the implementation.

---

## Conventions

### Authentication

`Authorization: Bearer <token>`, where the token comes from `api.token`, `SELF_API_TOKEN`, or the
`--token` flag of `self serve`.

**`/v1/health` and `/v1/version` are public** so a probe needs no credential. Everything else requires
the token when one is configured.

If **no** token is configured, the server refuses to bind any address other than loopback:

```
ApiError: refusing to bind a non-loopback address without api.token configured
```

That is deliberate. An unauthenticated API on `0.0.0.0` is remote code execution with a JSON front end.

### Errors

```json
{"error": {"code": "not_found", "message": "no such workspace", "details": {"workspace": "ws-x"}}}
```

| Status | `code` | Cause |
|---|---|---|
| 400 | `validation_error`, `invalid_json`, `invalid_argv`, `invalid_body` | malformed request |
| 401 | `unauthorized` | missing or wrong token |
| 403 | `forbidden`, `network_policy` | egress denied, permission refused |
| 404 | `not_found` | no such workspace or route |
| 405 | `method_not_allowed` | wrong verb (`details.allowed` lists valid ones) |
| 409 | `conflict` | name already taken, workspace in the wrong state |
| 413 | `body_too_large` | exceeds `api.max_body_bytes` (default 256 KiB) |
| 429 | `resource_exhausted` | `limits.max_concurrent` or a cgroup limit |
| 500 | `internal_error` | unexpected; **details are logged, never returned** |
| 503 | `unavailable` | subsystem down (browser not provisioned, gateway stopped) |

A 500 never contains a stack trace, a file path or a credential. The traceback goes to
`var/logs/self.log` with `event: api.error`.

### Exec semantics

`POST /v1/workspaces/{id}/exec` returns **HTTP 200 when the request succeeded**, even if the command
exited non-zero. Check `execution.exit_code`. Conflating transport success with command success breaks
retry logic.

Output is capped by `limits.max_output_bytes` (default 1 MiB); `execution.truncated` is `true` when the
cap was hit.

---

## Endpoints

### `GET /v1/version` — public

```json
{"api": "v1", "uptime_s": 183.2, "python": "3.11.2", "backend": "namespace"}
```

### `GET /v1/health` — public

Returns **200** when every check is `ok` or `degraded`, **503** when any check is `failing`.
`degraded` still serves traffic.

```json
{
  "status": "ok",
  "checked_at": 1797200000.0,
  "version": "1",
  "checks": [
    {"name": "database", "status": "ok", "detail": "1 workspace(s)", "latency_ms": 0.4,
     "data": {"workspaces": 1}},
    {"name": "cgroups",  "status": "ok", "detail": "controllers=cpuset,cpu,io,memory,hugetlb,pids"},
    {"name": "egress_gateway", "status": "ok", "detail": "listening on 127.0.0.1:8888"},
    {"name": "browser",  "status": "ok", "detail": "provisioned"}
  ]
}
```

Checks verify **capabilities**, not heartbeats. A process that is alive but cannot create a cgroup
reports `failing`, because that is the state in which workspaces silently lose their limits.

### `GET /v1/config`

Effective configuration with the token reduced to `"[set]"` / `null`. Includes `api.auth_enforced`,
because reporting "no token" while authentication is in force would mislead an operator.

### `GET /v1/workspaces?include_removed=false`

```json
{"workspaces": [{"id": "ws-rq4ge8jkm4cg", "name": "demo", "profile": "python", "state": "ready",
                 "memory_mb": 512, "cpu_quota": 1.0, "pids_max": 256, "netns": "self-ws-…"}]}
```

`state` is one of `defined`, `ready`, `stopped`, `error`, `removed`.

### `POST /v1/workspaces`

```json
{"name": "demo", "profile": "python", "memory_mb": 512, "cpu_quota": 1.0,
 "pids_max": 256, "description": "optional", "labels": {"team": "x"},
 "allow_git_credentials": false, "network": true, "start": true}
```

Returns **201** with the workspace. `profile` must exist in `environments/`.
`allow_git_credentials` injects `GITHUB_TOKEN`/`GH_TOKEN` from the control plane's environment and
logs `security.git_credentials_injected` — do not enable it for untrusted code.

### `GET /v1/workspaces/{id}` · `POST …/start` · `POST …/stop` · `DELETE …?preserve_project=1`

`stop` keeps the root filesystem; `start` resumes it. `DELETE` removes the workspace and its
cgroup/netns; `preserve_project=1` keeps the project files for inspection.

### `POST /v1/workspaces/{id}/exec`

```json
{"argv": ["python3", "-m", "pytest", "-q"],
 "timeout_s": 120, "cwd": "/workspace", "env": {"CI": "1"},
 "stdin": "", "use_network": true}
```

`argv` is **required** and must be a non-empty array of strings.

```json
{"execution": {"exec_id": "ex-…", "exit_code": 0, "timed_out": false, "oom_killed": false,
               "duration_ms": 812.4, "stdout": "…", "stderr": "…", "truncated": false}}
```

There is deliberately **no shell**. `{"command": "ls -la"}` returns `400 invalid_argv`:

> argv must be a non-empty array of strings (a shell string is deliberately not accepted)

Use `{"argv": ["sh", "-c", "…"]}` if you genuinely need a shell — that makes the shell an explicit,
auditable choice in the request instead of an accident in the server.

### `POST /v1/workspaces/{id}/snapshot` · `GET …/snapshots`

`{"note": "before refactor"}` → `201 {"snapshot": {"id": "sn-…", "size": 623}}`.
Snapshots are retained per `storage.snapshots_per_workspace`.

### `GET /v1/workspaces/{id}/files?path=…&max_bytes=262144`

Read a UTF-8 file from the workspace project tree.

```json
{"path": "src/app.py", "size": 1204, "read_bytes": 1204, "truncated": false, "content": "…"}
```

| Condition | Response |
|---|---|
| path escapes the project directory | `403 path_outside_workspace` |
| not UTF-8 text | `415 binary_file` (with `size`, so you know what you are dealing with) |
| directory | `400 not_a_file` |
| missing | `404 file_not_found` |
| `path` absent | `400 invalid_path` |

**Path containment is the security-relevant part, and it is checked after `resolve()`.** The agent can
create symlinks and `..` segments inside its own workspace; resolving first collapses those, and only
then is the result required to sit under the project root. A check performed *before* resolving accepts
`a/../../etc/passwd`. Both cases are covered by tests, including a symlink pointing outside.

`max_bytes` is clamped to 8 MiB so a single call cannot pull a gigabyte into memory. `truncated` tells
you the read was partial rather than silently returning a prefix.

### `GET /v1/workspaces/{id}/usage`

Configured limits and observed cgroup consumption, side by side.

```json
{
  "workspace": "ws-…",
  "limits": {"memory_mb": 512, "cpu_quota": 1.0, "pids_max": 256},
  "observed": {
    "memory_current_bytes": 4194304,
    "memory_peak_bytes": 67108864,
    "memory_max_bytes": 536870912,
    "pids_current": 3,
    "oom_kills": 0,
    "cpu_usage_usec": 1204000
  }
}
```

Both halves are returned on purpose. A limit that is configured but **not applied** produces exactly the
same `/v1/config` output as one that is applied — the difference is only visible in `observed`. That was
real bug N-15 in this repository, and this endpoint exists so the symptom is one request away.

If `memory_peak_bytes` is `0`, the response carries a `warning` explaining the two possible causes
(nothing has run yet, or the payload is not in its cgroup).

### `POST /v1/workspaces/{id}/toolchain`

`{"toolchain": "python"}` → installs the profile's toolchain into the workspace.

### `POST /v1/browser`

```json
{"workspace": "ws-…", "url": "https://example.com", "mode": "screenshot",
 "full_page": false, "timeout_s": 60}
```

`mode`: `screenshot` | `html` | `console` | `eval`.

Returns **200** with `{"browser": {...}}`, or **502** when the page could not be captured.

```json
{"browser": {"ok": true, "url": "https://example.com", "title": "Example Domain",
             "screenshot": "/…/var/artifacts/screenshots/ws-…-screenshot-….png",
             "load_ms": 427, "page_errors": [], "failed_requests": []}}
```

**Limitation, measured:** a very large single document cannot be captured. `https://pypi.org/simple/`
returns 49.8 MB of HTML and kills the renderer; the driver reports
`screenshot failed: … (large pages may exceed the workspace memory limit; raise memory_mb or capture a
narrower URL)`. `/simple/pyyaml/` and `github.com` work in 0.3–1.0 s.

### `GET /v1/logs?limit=200&level=ERROR&workspace=ws-…&query=regex&raw=1`

Newest-first across every stream. `raw=1` includes raw command output (hidden by default because it is
arbitrary program text).

```json
{"count": 1, "records": [{"ts": "2026-12-13T22:16:29Z", "level": "ERROR", "logger": "self.api",
                          "message": "…", "source": "self.log", "event": "api.error",
                          "workspace": null}]}
```

### `GET /v1/profiles`

```json
{"profiles": ["base", "python", "javascript", "go", "rust"], "count": 13}
```

---

## Metrics (separate port)

`GET http://<host>:9464/metrics` — Prometheus text format, **unauthenticated by design** (a scraper
holds no SELF token). It exposes only values derivable from state an operator can already see: counts,
durations, cgroup usage. No command output, no environment, no tokens.

`GET /-/healthy` on the same port returns `200 ok` for liveness probes.

| Metric | Type | Meaning |
|---|---|---|
| `self_workspaces{state}` | gauge | workspaces by state, recomputed from SQLite |
| `self_workspaces_total` | gauge | total |
| `self_executions_total` | counter | commands executed since install |
| `self_executions_failed_total` | counter | non-zero exits |
| `self_executions_timeout_total` | counter | killed on timeout |
| `self_executions_oom_total` | counter | killed by the OOM killer |
| `self_workspace_memory_current_bytes{workspace}` | gauge | live cgroup usage |
| `self_workspace_memory_peak_bytes{workspace}` | gauge | peak |
| `self_workspace_cpu_usage_usec{workspace}` | gauge | cumulative CPU |
| `self_audit_events_1h{window}` | gauge | recent audit volume |
| `self_uptime_seconds` | gauge | process uptime |

Metrics are recomputed from durable state on each scrape rather than held in memory: a gauge in RAM
resets on restart and lies after a crash.

---

## Client

```sh
self version
self health
self workspaces create demo --profile python --memory-mb 512
self exec ws-… -- python3 -m pytest -q
self exec ws-… --timeout 30 -- sh -c 'make && make test'
self browser --workspace ws-… https://example.com
self logs --level ERROR --limit 20
self snapshot create ws-… --note "before refactor"
```

`self exec` takes everything after `--` as an **argv array**. `--timeout`, `--cwd` and `--no-network`
come before it. Flags after `--` reach the command untouched: `self exec ws-1 -- head -5 file` runs
`head` with `-5`.

Exit codes: 0 success, the command's exit code if it failed, 1 for transport/API failure, 2 for usage.

Environment: `SELF_API_URL`, `SELF_API_TOKEN`.
