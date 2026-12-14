# SELF — Infrastructure Architecture

**Version:** 1.0 · **Date:** 2026-12-13
**Status:** implemented in this repository (Phase 1–9 of `reports/implementation-roadmap.md`)

---

## 1. Design goals and non-goals

**Goals**
1. Give an autonomous agent a *place to work* that is isolated, bounded, auditable and disposable.
2. Keep every capability behind a small typed interface so a better backend can replace it without
   touching callers.
3. Be honest about the environment: capabilities are probed, not assumed; unavailable things are reported
   as unavailable with the exact reason.
4. Accept only the dependencies that already exist or can be fetched from the reachable ecosystems
   (PyPI, npm, github.com). No hidden installation magic.

**Non-goals for this phase** (per the brief): the AI agent itself, in-sandbox model inference, multi-tenant
cloud scheduling, paid services.

---

## 2. Layers

```
┌──────────────────────────────────────────────────────────────────────────────┐
│  A. CONTROL PLANE            infrastructure/api, orchestration, core          │
│     CLI + HTTP API · typed config · workspace lifecycle · profiles · audit    │
├──────────────────────────────────────────────────────────────────────────────┤
│  B. EXECUTION PLANE          infrastructure/execution-runtime, workspace-     │
│     Runtime backends · namespace sandbox · cgroups · scrubbed env · timeouts  │
│     workspace_manager                                                         │
├──────────────────────────────────────────────────────────────────────────────┤
│  C. DEVELOPMENT SERVICES     environments/*, orchestration/installer,         │
│     toolchain profiles · package managers · browser automation · git          │
├──────────────────────────────────────────────────────────────────────────────┤
│  D. DATA PLANE               infrastructure/storage                            │
│     SQLite state/audit · artifact store · validated tar snapshots             │
├──────────────────────────────────────────────────────────────────────────────┤
│  E. QUALITY & SECURITY       infrastructure/security, networking/policy       │
│     Landlock · no_new_privs · egress policy · secret scrubbing · tests        │
├──────────────────────────────────────────────────────────────────────────────┤
│  F. OBSERVABILITY            infrastructure/monitoring                        │
│     metrics exporter · health checks · execution history · JSON logs          │
└──────────────────────────────────────────────────────────────────────────────┘
```

Dependency rule: **layers point downward only.** `core` depends on nothing internal; `api` may depend on
everything; nothing below `api` imports `api`. `monitoring` may be imported by any layer (it is a passive
sink) but imports only `core` and `storage`.

Module map:

| Layer | Module | Responsibility |
|---|---|---|
| A | `core/config.py` | Typed settings, TOML + env, validation |
| A | `core/logging.py`, `core/redact.py` | JSON logs, secret scrubbing |
| A | `core/errors.py`, `core/ids.py`, `core/paths.py` | Error taxonomy, ids, path containment |
| A | `workspace_manager/*` | Workspace model, store, image materialisation, lifecycle |
| A | `orchestration/profiles.py`, `installer.py` | Toolchain manifests, availability, install |
| A | `api/server.py`, `api/cli.py` | HTTP API, CLI |
| B | `execution_runtime/backend.py` | `Runtime` protocol, capability reporting, backend selection |
| B | `execution_runtime/namespace_backend.py` | namespace + chroot sandbox launcher |
| B | `execution_runtime/cgroups.py` | cgroup v2 limits, stats, teardown |
| B | `execution_runtime/env.py` | environment allowlist |
| B | `execution_runtime/runner.py` | exec lifecycle, timeouts, bounded capture, audit |
| C | `environments/*/profile.toml` | declarative toolchains + smoke tests |
| C | `browser/provision.py`, `browser/driver.py` | Chromium provisioning (npm) + screenshot driver |
| D | `storage/sqlite.py` | control-plane state, audit, execution history (WAL mode) |
| D | `workspace_manager/manager.py` (`_safe_extract`, `snapshot`/`restore`) | snapshot/restore as validated `tar.gz` + metadata; artifact files under `var/artifacts`, indexed in SQLite |
| E | `security/landlock_helper.py` | Landlock ruleset application (standalone helper executed in the entry pipeline) |
| E | `networking/netns.py`, `proxy.py`, `dns.py`, `policy.py` | isolation + egress control |
| F | `monitoring/{metrics,tracing,logs,health,server}.py` | Prometheus exposition, OTel-model spans, log aggregation, capability health checks |

---

## 3. Control plane

### 3.1 Configuration

Single typed settings object (`infrastructure.core.config.Settings`) built from
`configs/self.toml` and `SELF_*` environment overrides. Everything the system can vary is a field with a
default, a type, and validation (`__post_init__`). No module reads `os.environ` directly except
`config.py`; no module hardcodes a path outside `paths.py`.

Validation guarantees at startup:
- `var/` subtree exists and is writable;
- limits are internally consistent (`memory_mb ≥ 128`, `cpu ≤ available`, `max_concurrent ≥ 1`);
- `api.bind` outside loopback requires `api.token` (refuses to start unauthenticated on a public iface);
- egress allowlist file parses and contains no RFC1918 entries.

### 3.2 Workspace lifecycle

```
        create                start                 stop
  ∅ ──────────────► defined ─────────► running ─────────► stopped
        │               │                │  ▲                │
        │               └── remove ──────┼──┼────────────────┘
        └──────────── remove ────────────┴──┘                (terminal)
```

States are stored in SQLite (`var/state/self.db`) — the **only** source of truth; the filesystem is
derived state and can be rebuilt from the DB + snapshots. Each workspace owns:

```
var/workspaces/<id>/
├── root/         # sandbox rootfs (disposable, regenerated from the image)
│   ├── usr/bin/sbin/lib*   # read-only binds from the host
│   ├── etc/                # synthetic passwd/group/resolv.conf/hosts
│   ├── dev/                # null, zero, urandom, random, tty
│   ├── proc/               # private procfs
│   ├── tmp/                # tmpfs 64 MiB
│   ├── usr/local/          # overlay: image lower + workspace upper (private installs)
│   └── workspace/          # bind of ../project (the only persistent writable tree)
├── project/      # persistent project files (survives stop/start, included in snapshots)
├── state/        # workspace-private state: cgroup name, netns name, timings
└── logs/         # per-workspace execution logs (bounded, rotated)
```

### 3.3 API

`infrastructure/api/server.py` — stdlib `ThreadingHTTPServer`, JSON only, `Bearer` token auth when
configured, uniform error envelope `{"error":{"code","message","details"}}`. Endpoints are thin: validate →
call manager/runtime → serialise. No business logic in handlers.

---

## 4. Execution plane

### 4.1 `Runtime` interface (the swap point)

```python
class Runtime(Protocol):
    name: str
    def capabilities(self) -> Capabilities: ...
    def prepare(self, ws: Workspace) -> None: ...
    def execute(self, ws, spec: ExecSpec) -> ExecResult: ...
    def teardown(self, ws) -> None: ...
```

Backends:

| Backend | Isolation | Status here | When to use |
|---|---|---|---|
| `namespace` | mount/PID/UTS/IPC/net namespaces + chroot + uid drop + Landlock + cgroups | **implemented and tested** | any Linux host without KVM |
| `gvisor` | OCI + runsc syscall kernel | adapter stub, reports `unavailable` (`runsc` absent) | host with apt/available `runsc` |
| `microvm` (E2B/Firecracker) | hardware VM | adapter stub, reports `unavailable` (no `/dev/kvm`) | server with nested virt |
| `local` | none | implemented, **refused unless `allow_unsafe_local=true`** | debugging only |

`backend.select(settings)` probes in order `microvm → gvisor → namespace → local`, and returns the first
whose `capabilities().available` is true, so the same control plane runs on a laptop, this sandbox, or a
KVM server without code changes.

### 4.2 Sandbox composition (namespace backend)

Executed by a generated entry script inside a fresh namespace, in this order:

1. `unshare --mount --pid --fork --uts --ipc [--net=<ws-netns>]`
2. `mount --make-rprivate /` — no mount events escape to the host namespace
3. bind-mount system trees **read-only** (`/usr /bin /sbin /lib /lib64`), synthetic `/etc`, private `/proc`,
   `tmpfs` for `/tmp` (64 MiB, `nosuid,nodev,noexec`) and `/run`
4. overlay for `/usr/local`: lower = image dir (ro), upper = workspace state → private installs
5. bind `project/` → `/workspace` (the only persistent tree)
6. minimal device nodes (`null`, `zero`, `random`, `urandom`, `tty`) created with `mknod`, no `/dev/mem`,
   no host block devices
7. `landlock_apply.py` (write-rights allowlist: `/workspace`, `/tmp`, `/usr/local`, `/dev/*`)
8. `setpriv --no-new-privs --reuid=<uid> --regid=<gid> --clear-groups` (uid 1000 unless user ns maps root)
9. `exec` the requested command with the **scrubbed environment** and `cwd=/workspace`

Resource limits are applied by cgroups **before** exec (`systemd-run --scope` when available, otherwise
create the cgroup and attach the PID; final fallback `RLIMIT_AS`/`RLIMIT_NPROC` via `prlimit`). Timeouts are
enforced by the supervisor, which kills the whole process group and the cgroup, then reaps.

### 4.3 Execution record

Every `execute()` writes one row: id, workspace, argv (redacted), cwd, start/end, duration, exit code,
signal, timeout flag, stdout/stderr sizes, truncated flags, cgroup peak memory, backend, policy decision.
Stdout/stderr are captured to bounded ring buffers (default 1 MiB each) and archived in
`var/logs/<workspace>/<exec-id>.log`.

---

## 5. Controlled internet access

Three independent mechanisms, each sufficient alone, together defence in depth:

1. **No route** — each workspace runs in its own network namespace whose only interface is a veth peer to
   the gateway; there is no route to the host's `eth0`, to `169.254.0.20/30` (the provider link), or to any
   other workspace.
2. **Allowlisting proxy** — `HTTP(S)_PROXY=http://<gw>:8888`; the gateway implements `CONNECT` and
   absolute-form HTTP, resolves the target, **rejects any address in loopback, RFC1918, link-local
   (incl. `169.254.169.254`), CGNAT, multicast, or IPv6 ULA space**, then checks the host against the
   policy for that workspace (profile allowlist ⊆ global allowlist), then dials.
3. **DNS policy** — the workspace resolver points at the gateway's stub resolver, which answers only names
   permitted by policy (forwarding to the upstream resolver) and `NXDOMAIN` otherwise; this prevents
   exfiltration through arbitrary DNS names and makes policy legible in logs.

Every decision is a structured event (`network.deny`, `network.allow`, `network.deny_private`) carrying
workspace id, host, resolved address, port and reason. Payloads are never logged.

Policy file `configs/egress-allowlist.toml`:
```toml
[global]
allow = ["pypi.org", "files.pythonhosted.org", "registry.npmjs.org", "github.com", ...]
deny  = ["169.254.0.0/16", "127.0.0.0/8", "10.0.0.0/8", ...]   # enforced in code as well
[profiles.python]
allow = ["pypi.org", "files.pythonhosted.org"]
```

---

## 6. Development services

**Profiles** are declarative (`environments/<name>/profile.toml`):
```toml
[profile]
name = "python"
description = "Python 3.11 + pip + venv"
base = "base"

[toolchains.python]
source = "system"          # system | pip | npm | apt | github-release | unsupported
binary = "python3"
verify = "python3 -c 'print(1+1)'"
required_endpoints = []

[toolchains.go]
source = "github-release"
binary = "go"
verify = "go version"
required_endpoints = ["go.dev"]
note = "mirror blocked in this environment; see reports/network-audit.md"
```

`installer.py` never pretends: `source = "apt"` or a toolchain whose `required_endpoints` are unreachable is
reported `unavailable` with the endpoint named. Installation happens **inside** the workspace sandbox, so
every install is subject to the same limits and audit trail as any other command.

**Browser automation**: `browser/provision.py` materialises Chromium from
`@sparticuz/chromium@131.0.1` (npm, reachable) plus the `al2023` shared-library tarball it ships, then
records a SHA-256 manifest. `browser/driver.py` runs a small Node ESM script **inside the workspace sandbox**
(`playwright-core` + `chromium.executablePath()`), capturing a PNG screenshot, console messages, and page
errors into `var/artifacts/screenshots` / `var/logs`. Playwright’s own CDN is blocked here, which is why
the bundled Chromium is authoritative and Playwright acts only as the CDP client.

## 7. Data plane

| Store | Implementation | Notes |
|---|---|---|
| Control state, audit, execution history | SQLite (`var/state/self.db`), WAL | no server, transactional, single file to back up |
| Artifacts | content-addressed FS (`var/artifacts/<sha256[:2]>/<sha256>`), index in SQLite, quota + retention | deduplicating, immutable |
| Snapshots | `tar.gz` of `project/` + metadata JSON, in `var/snapshots/<ws>/<ts>.tar.gz` | restore into a new or same workspace |
| PostgreSQL | PyPI `pgserver` (bundled binaries, no apt) | adapter used when installed; `storage/postgres.py` |
| Redis | PyPI `redislite` | adapter used when installed; `storage/redis.py` |
| Object storage (MinIO/S3) | `ObjectStore` interface + local FS implementation | S3 adapter documented, not enabled (no reachable endpoint) |
| Vector (Qdrant) | `VectorStore` interface + SQLite/pure-Python cosine implementation | Qdrant adapter documented, not enabled |

Interfaces are async-agnostic plain methods so a remote implementation (S3, Qdrant HTTP) can be dropped in
without changing callers.

## 8. Quality and security

| Control | Where |
|---|---|
| Secret scrubbing of all logs/audit | `core/redact.py` (always active) |
| Environment allowlist for sandboxes | `execution_runtime/env.py` |
| Path containment (no traversal out of `var/`) | `core/paths.py` + every mutating API |
| `no_new_privs` + uid drop | entry script (`setpriv`) |
| Landlock write-rights allowlist | `security/landlock.py` |
| cgroup limits (memory/pids/cpu) | `execution_runtime/cgroups.py` |
| Egress allowlist + private-range denial | `networking/policy.py`, `proxy.py` |
| API token required off-loopback | `core/config.py` validation |
| Dependency pins | `requirements*.txt` with `==` |
| Automated tests (unit + integration + adversarial) | `tests/` |

## 9. Observability

- **Metrics**: `GET /metrics` in Prometheus text format — workspaces by state, executions total/duration,
  failures, cgroup memory, disk usage, egress allows/denies, artifact store size. No external server needed;
  `monitoring/prometheus.yml` is **not** provided — there is no Prometheus here to read it, and
  shipping an unvalidated config file implies a deployment that was never tested. The exposition
  endpoint is what matters and it is verified.
- **Logs**: one JSON object per line, `ts, level, logger, event, workspace, exec, duration_ms, …`, with
  secrets redacted. Written to `var/logs/self.log` and stdout.
- **Health**: `GET /health` and `self doctor` probe each subsystem (paths writable, cgroup available, sudo
  path, namespaces, netns support, proxy reachable, DB integrity, disk headroom, Chromium present) and
  return `ok | degraded | failed` per check with remediation hints.
- **History**: `self history` / `GET /v1/executions` — every command, its outcome and its logs.

## 10. Failure handling

| Failure | Behaviour |
|---|---|
| Sandbox setup fails mid-way | teardown helper unmounts and removes the partial rootfs; workspace goes `stopped` with a recorded error |
| Command exceeds timeout | process group + cgroup killed (`SIGTERM`, then `SIGKILL` after 5 s), exit recorded as `timeout` |
| OOM inside workspace | cgroup `memory.events` shows `oom`; execution recorded as `oom_killed`, control plane unaffected |
| Proxy/gateway down | executions still run; network calls fail fast with a clear error; health reports `degraded` |
| Corrupt state DB | `sqlite3` integrity check on start; `self doctor --repair` rebuilds derived dirs from DB |
| Leftover namespaces/cgroups after crash | `self gc` reconciles DB against `/run/netns` and `/sys/fs/cgroup` and cleans orphans |

## 11. Extension points (deliberately small)

1. New runtime backend → implement `Runtime`, register in `backend.py`.
2. New toolchain → add `environments/<name>/profile.toml`; no code.
3. New storage backend → implement the interface in `storage/`.
4. New API surface for agents (MCP/ACP) → map onto the existing service layer in `api/`; no layer below
   changes.
5. Model routing / agent loop → outside this layer; the API is the contract.
