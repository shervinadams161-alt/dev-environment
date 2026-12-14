# SELF — Implementation Roadmap

**Date:** 2026-12-13
**Basis:** `environment-audit.md`, `hardware-inventory.md`, `network-audit.md`, `security-audit.md`
**Guiding constraint:** build what can be *verified in this sandbox*; declare (never fake) what cannot.

The roadmap is deliberately reorganised around the audit findings rather than the brief's ordering, because
three audit facts change the dependency graph:

1. **No `/dev/kvm`** ⇒ a Firecracker backend cannot be built or tested here. The isolation layer is therefore
   built behind a `Runtime` interface with a namespace backend, and the E2B/Firecracker backend is
   specified as a drop-in adapter.
2. **Egress is a provider allowlist of exactly three ecosystems** (`github.com`, `pypi.org`,
   `registry.npmjs.org`) ⇒ all software acquisition flows through pip/npm/Git. Toolchain profiles whose
   mirrors are blocked are *declared* and *reported* as `unavailable` at runtime instead of silently failing.
3. **`apt` is blocked and no container runtime exists** ⇒ there is no "install Docker and put things in
   containers" path. The sandbox is composed from kernel primitives that are verified present
   (namespaces, cgroup v2, Landlock, overlayfs) plus a userspace egress gateway.

---

## Phase 0 — Inspection and audit  ✅ complete
| Task | Deliverable | Status |
|---|---|---|
| OS, kernel, arch, init, packages, package managers | `reports/environment-audit.md` §1 | ✅ |
| CPU/RAM/disk/GPU/virtualisation | `reports/hardware-inventory.md` | ✅ |
| Interfaces, routes, DNS, egress matrix, ports, netfilter capability | `reports/network-audit.md` | ✅ |
| Privileges, LSMs, sysctls, secrets exposure, threat model | `reports/security-audit.md` | ✅ |
| Feasibility gates for candidate components | `reports/implementation-roadmap.md` (this file) | ✅ |

**Feasibility gates probed before writing production code** (each turned into an automated check where
possible):

| Gate | Probe | Result |
|---|---|---|
| Unprivileged user namespaces | `unshare --user --map-root-user` | pass |
| Named network namespaces + veth | `ip netns add` / `ip link add type veth` | pass |
| cgroup v2 limits | write `memory.max` on a child cgroup | pass |
| Overlayfs | `mount -t overlay` | pass |
| `chroot` + mount namespace + read-only binds | prototype rootfs, run `/bin/sh` | pass |
| Egress proxy with allowlist | CONNECT to pypi → 200, example.com → 403, direct TCP → timeout | pass |
| Chromium without apt/CDN | `@sparticuz/chromium` + extracted `al2023` libs → **PNG screenshot 14 529 B** | pass |
| PostgreSQL / Redis without apt | PyPI `pgserver` → `select version()`; `redislite` → set/get | pass |

---

## Phase 1 — Foundation (Component 1)
| # | Task | Deliverable | Verification |
|---|---|---|---|
| 1.1 | Directory layout, git-ignore policy for runtime state | repo tree, `.gitignore` | `ls`, `git status` clean |
| 1.2 | Typed configuration model + TOML + env overrides + validation | `infrastructure/core/config.py`, `configs/self.toml` | unit tests |
| 1.3 | Structured JSON logging with secret redaction | `infrastructure/core/logging.py`, `core/redact.py` | unit tests + `artifacts/logs` |
| 1.4 | Error taxonomy, id generation, path safety | `core/errors.py`, `core/ids.py`, `core/paths.py` | unit tests |
| 1.5 | Reproducible bootstrap (venv + pins + smoke) | `scripts/install.sh`, `requirements*.txt` | run twice, idempotent |

## Phase 2 — Workspace manager (Component 2)
| # | Task | Deliverable | Verification |
|---|---|---|---|
| 2.1 | Workspace model + metadata store + state machine | `workspace_manager/models.py`, `store.py` | unit tests |
| 2.2 | Materialise workspace image from environment profile | `workspace_manager/image.py` | inspect tree, `test_image_layout` |
| 2.3 | Lifecycle: create / start / stop / remove / list / status | `workspace_manager/manager.py` | integration tests |
| 2.4 | Per-workspace CPU/memory/PID limits | cgroup v2 in `execution_runtime/cgroups.py` | `test_memory_limit`, `test_pids_limit` |
| 2.5 | Persistent project data vs disposable rootfs | `var/workspaces/<id>/{root,project,state}` | `test_persistence` |
| 2.6 | Snapshots + restore | `storage/snapshots.py` | `test_snapshot_roundtrip` |

## Phase 3 — Execution runtime (Component 3)
| # | Task | Deliverable | Verification |
|---|---|---|---|
| 3.1 | `Runtime` protocol + capability reporting | `execution_runtime/backend.py` | unit test |
| 3.2 | Namespace backend: mount/PID/UTS/IPC isolation, minimal `/dev`, ro system binds, synthetic `/etc` | `execution_runtime/namespace_backend.py` | `test_filesystem_isolation` |
| 3.3 | Privilege drop: uid/gid map, `no_new_privs`, rlimits, Landlock rules | `security/landlock.py`, `execution_runtime/env.py` | `test_landlock_blocks_path`, `test_no_new_privs` |
| 3.4 | Scrubbed environment (no token inheritance) | `execution_runtime/env.py` | `test_env_scrubbed` |
| 3.5 | Timeouts + process-group/cgroup kill + bounded output capture | `execution_runtime/runner.py` | `test_timeout_kills_tree` |
| 3.6 | Full audit record per execution | `monitoring/audit.py` → SQLite | `test_audit_record` |
| 3.7 | Optional seccomp profile (source + build script) | `security/seccomp/` | build + attach on demand |

## Phase 4 — Controlled internet (Component 4)
| # | Task | Deliverable | Verification |
|---|---|---|---|
| 4.1 | Per-workspace network namespace + veth + no host route | `networking/netns.py` | `test_network_no_host_route` |
| 4.2 | Egress gateway: CONNECT/HTTP proxy, domain allowlist, deny RFC1918 + metadata | `networking/proxy.py`, `configs/egress-allowlist.toml` | `test_proxy_denies_private`, `test_proxy_allowlist` |
| 4.3 | Stub DNS with per-name policy | `networking/dns.py` | `test_dns_policy` |
| 4.4 | Structured network audit events | `monitoring/audit.py` | `test_network_audit` |
| 4.5 | Metadata SSRF test from inside a workspace | `tests/integration/test_isolation.py` | `test_metadata_unreachable` |

## Phase 5 — Toolchains (Component 5)
| # | Task | Deliverable | Verification |
|---|---|---|---|
| 5.1 | Profile manifest schema + loader + validator | `orchestration/profiles.py`, `environments/*/profile.toml` | unit tests |
| 5.2 | Installer (pip / npm / apt / github-release / unsupported) | `orchestration/installer.py` | `test_profile_install_python` |
| 5.3 | Availability probe per profile and per tool | `self profiles` CLI + report | `test_profiles_report` |
| 5.4 | Toolchain smoke tests in a workspace | `environments/*/smoke/*` | `test_compile_c`, `test_node_run`, `test_python_run` |

## Phase 6 — Browser automation (Component 6)
| # | Task | Deliverable | Verification |
|---|---|---|---|
| 6.1 | Provision Chromium into the image from npm (no CDN) | `browser/provision.py` | file exists + `ldd` clean |
| 6.2 | Screenshot / navigate / console-log capture driver | `browser/driver.py`, `scripts/browser-*.mjs` | `test_browser_screenshot` → `artifacts/screenshots/` |
| 6.3 | Run browser inside a workspace sandbox (not the control plane) | `browser/driver.py` uses `Runtime` | isolation asserted in test |
| 6.4 | Artifact collection (png, console.ndjson, har-lite) | `storage/artifacts.py` | files in `artifacts/` |

## Phase 7 — Storage & databases (Component 7)
| # | Task | Deliverable | Verification |
|---|---|---|---|
| 7.1 | Artifact store (content-addressed, quota, retention) | `storage/artifacts.py` | unit + retention test |
| 7.2 | SQLite backend (control-plane state + audit) | `storage/sqlite.py` | `test_sqlite_persist` |
| 7.3 | PostgreSQL adapter (PyPI `pgserver`, no apt) | `storage/postgres.py` | `test_postgres_start_query` |
| 7.4 | Redis adapter (PyPI `redislite`) | `storage/redis.py` | `test_redis_persist` |
| 7.5 | Object-store interface (MinIO/S3 documented, local FS implemented) | `storage/objects.py` | `test_object_roundtrip` |
| 7.6 | Vector store interface (Qdrant documented, SQLite placeholder) | `storage/vector.py` | `test_vector_roundtrip` |

## Phase 8 — Observability (Component 8)
| # | Task | Deliverable | Verification |
|---|---|---|---|
| 8.1 | Prometheus text exporter (no external server) | `monitoring/metrics.py` | `curl /metrics` |
| 8.2 | Health checks (fs, cgroup, namespaces, proxy, db, disk) | `monitoring/health.py`, `self doctor` | `test_health_report` |
| 8.3 | Execution history + failure reports | `monitoring/audit.py`, `self history` | `test_history` |
| 8.4 | Prometheus scrape config + Grafana dashboard JSON (for a future host) | `monitoring/prometheus.yml`, `monitoring/grafana-dashboard.json` | files validate as JSON/YAML-lite |
| 8.5 | Supervisor with restart + crash loop backoff | `scripts/self-supervisor.sh` | manual run documented |

## Phase 9 — API & documentation
| # | Task | Deliverable | Verification |
|---|---|---|---|
| 9.1 | HTTP API (stdlib, token auth, JSON errors) | `api/server.py` | `test_api_*` |
| 9.2 | CLI (`self …`) | `api/cli.py`, `scripts/self` | smoke |
| 9.3 | Architecture, API, operations, compatibility docs | `docs/*.md` | review |
| 9.4 | Test report, progress tracker, known limitations | `reports/*.md` | review |

## Phase 10 — Validation sweep
Run: `scripts/run-tests.sh` → unit + integration + black-box security tests; write
`reports/test-report.md` with pass/fail and unresolved issues; record artifacts under `artifacts/`.

---

## Deferred / out of scope for this environment (with reason and unblock condition)

| Item | Why deferred | Unblock |
|---|---|---|
| Firecracker microVM backend | no `/dev/kvm` (guest of KVM) | AP-8: host with nested virt → implement `runtime/backends/firecracker.py` |
| gVisor `runsc` | binary not obtainable (no apt, blocked repos) | AP-3: apt mirror → install `runsc`, register backend `gvisor` |
| Docker/Podman orchestration | no daemon, no images, no registry | AP-5 |
| Playwright first-party browsers (Firefox/WebKit) | `cdn.playwright.dev` blocked | AP-2 |
| Go/Rust/Java/.NET/PHP/Ruby toolchains | mirrors blocked | AP-4 |
| Grafana/Prometheus *servers*, MinIO, Qdrant servers | binaries not obtainable | AP-3/AP-5; interfaces already shipped |
| Real LLM agent loop (OpenHands/ACP) | needs model endpoint + a heavier host; brief says infrastructure, not agent | next programme phase; `docs/architecture.md` §Agent integration |

## Working rules adopted
- Every component ships **source + config + docs + tests + health check**.
- No component is "done" on install success alone — the integration suite exercises behaviour.
- Any command whose success we rely on is encoded in `scripts/` so it is reproducible.
- Destructive operations refuse to act outside `var/` and require explicit ids (+ `--force`).
- Nothing in this repository writes secrets to disk or logs; a redaction filter runs on every record.
