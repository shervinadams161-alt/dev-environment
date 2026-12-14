# Agent integration contract — SELF dev-environment

**Status:** stable for the `v1` API described here · **Audited:** 2026-12-14
(`arena/15fd8d59-dev-environment`).  This document is the contract an AI agent (or any automation)
integrates against.  The agent framework is **replaceable**: the contract is plain HTTP + JSON on
loopback with a bearer token; no SDK, no framework lock-in, no side channels.

Transport: `http://127.0.0.1:8420` (configurable `api.bind`/`api.port`, env `SELF_API_URL`).
Auth: `Authorization: Bearer <token>` (env `SELF_API_TOKEN`) on every route except `GET /`
(landing page) and `GET /v1/health`.  `401` without/with a wrong token.  Rate limit: 600
requests/min per source IP (`429 rate_limited` beyond it).  Max request body 256 KiB (`413`).

---

## 1. Typed interface (TypeScript-flavoured; JSON on the wire)

```ts
type WorkspaceState = "defined" | "ready" | "running" | "stopped" | "error" | "removed";

interface Workspace {                      // returned by create/list/get
  id: string;                              // "ws-<12 chars>"
  name: string;                            // 1..64, [A-Za-z0-9._-]
  profile: string;                         // "base" | "python" | "javascript" | "browser" | ...
  state: WorkspaceState;
  memory_mb: number;                       // effective limit (min of request/config)
  pids_max: number;
  cpu_quota: number;                       // cpu.max quota in cores
  netns: string | null;                    // e.g. "self-ws-ws-…"
  created_at: string;                      // ISO-8601 UTC
  updated_at: string;
  labels: Record<string, string>;
  last_error: string | null;
}

interface CreateWorkspaceRequest {
  name: string;
  profile?: string;                        // default "base"
  memory_mb?: number;
  cpu_quota?: number;
  pids_max?: number;
  network?: boolean;                       // false => no netns, executions run offline
  description?: string;
  labels?: Record<string, string>;
  allow_git_credentials?: boolean;         // default false
}

interface ExecRequest {
  argv: string[];                          // REQUIRED, execve form; never a shell string
  cwd?: string;                            // absolute in-sandbox path, default "/workspace"
  env?: Record<string, string>;            // merged over the profile env
  stdin?: string;                          // utf-8
  timeout_s?: number;                      // default limits.exec_timeout_s (120)
  use_network?: boolean;                   // default true; false => empty netns
}

interface ExecResult {
  exec_id: string;                         // "ex-<12 chars>"
  argv: string[];
  exit_code: number | null;                // null when killed by signal
  signal: number | null;
  timed_out: boolean;
  oom_killed: boolean;                     // true only if THIS execution hit the memory limit
  stdout: string;                          // capped at limits.max_output_bytes (1 MiB)
  stderr: string;
  stdout_truncated: boolean;
  stderr_truncated: boolean;
  duration_ms: number;
  started_at: string;
  backend: string;                         // "namespace"
  error: string | null;
}

interface Snapshot { id: string; workspace: string; created_at: string; size: number;
                     path: string; note: string | null; }

interface Usage {                          // from GET /v1/workspaces/{id}/usage
  observed: { memory_current_bytes: number; memory_peak_bytes: number;
              memory_max_bytes: number; pids_current: number; oom_kills: number;
              cpu_usage_usec: number };
}

interface ApiError { error: { code: string; message: string; details?: object } }
```

## 2. Routes

| Method & path | Purpose | Success |
|---|---|---|
| `GET /v1/workspaces` | list workspaces | `200 {workspaces: Workspace[], count}` |
| `POST /v1/workspaces` | create (`CreateWorkspaceRequest`) | `201 {workspace}` / `409 conflict` / `429` at capacity |
| `GET /v1/workspaces/{wid}` | fetch one | `200 {workspace}` |
| `DELETE /v1/workspaces/{wid}` | destroy (project preserved unless `?purge=…`) | `200` |
| `POST /v1/workspaces/{wid}/start` | start/rebuild runtime | `200` |
| `POST /v1/workspaces/{wid}/stop` | stop runtime, keep data | `200` |
| `POST /v1/workspaces/{wid}/exec` | run `ExecRequest` | `200 {execution: ExecResult}` |
| `GET /v1/workspaces/{wid}/exec` | execution history | `200 {executions: …}` |
| `GET /v1/workspaces/{wid}/usage` | cgroup counters | `200 {observed}` |
| `POST /v1/workspaces/{wid}/snapshot` | create snapshot `{note?}` | `201 {snapshot}` |
| `GET /v1/workspaces/{wid}/snapshot` | list snapshots | `200 {snapshots}` |
| `POST /v1/workspaces/{wid}/restore` | restore `{snapshot_id}` | `200` |
| `POST /v1/browser` | screenshot/html/console/eval inside a workspace | `200 {browser}` / `502` |
| `GET /v1/logs` | aggregated logs (`query`, `level`, `workspace`, `limit`) | `200 {records}` |
| `GET /v1/profiles` | available profiles | `200 {profiles}` |
| `GET /v1/health` | liveness + capability checks (no auth) | `200` |

CLI mirrors of the same API: `.venv/bin/self workspaces|create|exec|snapshot|browser|logs|…`
(`self browser install` provisions the browser runtime locally).

### Request/response examples

```bash
# create
curl -sX POST http://127.0.0.1:8420/v1/workspaces -H "Authorization: Bearer $SELF_API_TOKEN" \
     -H 'Content-Type: application/json' \
     -d '{"name":"agent-a","profile":"python","memory_mb":512}'
# -> 201 {"workspace": {"id": "ws-s2cw9jpytqtm", "state": "ready", ...}}

# execute (execve form; a shell needs an explicit argv)
curl -sX POST http://127.0.0.1:8420/v1/workspaces/ws-s2cw9jpytqtm/exec \
     -H "Authorization: Bearer $SELF_API_TOKEN" -H 'Content-Type: application/json' \
     -d '{"argv":["python3","-c","print(6*7)"],"timeout_s":30}'
# -> 200 {"execution": {"exit_code": 0, "stdout": "42\n", "oom_killed": false, ...}}

# snapshot
curl -sX POST http://127.0.0.1:8420/v1/workspaces/ws-s2cw9jpytqtm/snapshot \
     -H "Authorization: Bearer $SELF_API_TOKEN" -H 'Content-Type: application/json' \
     -d '{"note":"before refactor"}'
```

Browser request (`POST /v1/browser`):

```json
{
  "workspace": "ws-…",
  "url": "http://localhost:3000",
  "mode": "screenshot",          // "screenshot" | "html" | "console" | "eval"
  "full_page": true,
  "timeout_s": 60,
  "eval_script": "document.title"   // required when mode="eval"
}
```

## 3. Errors

| HTTP | `error.code` | When | Agent action |
|---|---|---|---|
| 400 | `invalid_json`, `invalid_argv`, `invalid_url`, `invalid_length`, `invalid_snapshot`, … | malformed input | fix the request; do not retry verbatim |
| 401 | `unauthorized` | missing/wrong token | fix credentials |
| 404 | `not_found` | unknown workspace/snapshot | re-list |
| 409 | `conflict` | name exists, wrong state | pick another name / `start` first |
| 413 | `body_too_large` | body > 256 KiB | split the payload (stdin/ files instead) |
| 429 | `rate_limited` | > 600 req/min per IP | back off ≥ 1 s |
| 500 | `internal_error` | unhandled server fault | retry once; surface to operator |
| 502 | (browser) | browser step failed | inspect `browser.error` |
| 503 | `browser_unavailable`, `logs_unavailable` | capability off | report |

Sandbox-side failures are **not** HTTP errors: a non-zero exit, `timed_out`, or `oom_killed` all
come back as `200` with the corresponding `ExecResult` fields — judge success on `execution`,
never on the HTTP status alone.

## 4. Permission boundaries (what an agent can and cannot do)

* The agent **can**: manage workspaces in the configured profiles, execute commands in them,
  snapshot/restore project trees, take screenshots, read logs/usage.
* The agent **cannot**: escape a workspace (namespaces, chroot, Landlock, NoNewPrivs, uid 1000),
  reach host services or private networks from a workspace (blackholes + gateway INPUT policy),
  choose an egress destination outside the allowlist of the workspace's profile (proxy
  identity is source-IP based; headers cannot escalate), pin memory/pids/cpu beyond config, run
  more than `limits.max_concurrent` workspaces at once, or read other workspaces' data.
* Egress is **proxy-only** inside workspaces: `HTTP(S)_PROXY`/`ALL_PROXY` are injected and
  `NO_PROXY` is empty.  There is no in-workspace DNS (documented non-goal); tools must honour the
  proxy variables.
* `allow_git_credentials=true` mounts git credentials into the workspace — off by default; treat
  enabling it as granting the workspace those credentials.

## 5. MCP / adapter evaluation

**Decision: keep the plain HTTP contract as the primitive; treat MCP as an optional adapter.**
Rationale, from the audit:

* The v1 API already covers the agent capability set (workspace lifecycle, exec, snapshots,
  browser, logs) with typed errors and no framework coupling; an MCP server would be a thin
  translation layer (tool schemas → `POST /exec` etc.) and can live outside this repository.
* MCP would add value for *tool discovery* and *host-side* integration, but adds a dependency and
  a second auth surface; nothing in the current agent scenarios needs it.
* Replacement test: any client that can speak HTTP+JSON to loopback with a bearer token is a
  complete SELF agent — no SDK required.  That property is the lock-in guard.

## 6. Compatibility and versioning

* The `v1` prefix is frozen: additive fields may appear, existing fields keep their meaning.
  Breaking changes go to `v2` in a different path prefix.
* `GET /v1/health` and `GET /v1/version` are the capability probes; agents should call health
  before first use and treat `5xx`/timeouts as "control plane down" (workspaces persist; restart
  the server and `POST /start` a workspace to rebuild its runtime).
* Rate limits and body caps are contract terms (429/413 behaviour is part of the interface).

## 7. Known contract caveats (honest list)

* `mode="eval"` with a long script is limited by `timeout_s` and output caps like any exec.
* Per-execution metrics (`oom_killed`, `memory_peak_bytes`) describe that execution only.
* `GET /v1/logs` exposes control-plane events too; filter by `workspace` when needed.
* The browser runtime must be provisioned (`self browser install` or the provisioner) before
  `/v1/browser` works; otherwise `503 browser_unavailable` / per-workspace provisioning error.
