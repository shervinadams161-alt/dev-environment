# Production-readiness baseline — SELF dev-environment

**Audit date:** 2026-12-14 · **Branch:** `arena/15fd8d59-dev-environment` · **Base commit:** `d809f90`
**Scope:** Phase 1 of the SELF Phase 2 engagement: establish what the implementation *verifiably
does* versus what its documentation *claims*, before any hardening work.

Status vocabulary used throughout the audit: **VERIFIED** (reproduced by execution on this host),
**IMPLEMENTED** (code exists and unit-tested, not exercised end-to-end here), **DOCUMENTED**
(claimed in prose only), **BLOCKED**, **FAILED**, **NOT TESTED**.

Environment: Linux 6.1.x host, Python 3.11.2, util-linux 2.38, cgroup v2, passwordless sudo
available to the audit user. Runtime is stdlib-only Python (~10.4k LOC).

---

## 1. Test and code baseline

| Item | Status | Evidence |
|---|---|---|
| Unit tests at `5cc2383` | VERIFIED | 164 passed / 6 skipped, 9.5 s (`.venv/bin/python -m pytest tests/unit`) |
| Privileged integration tests | VERIFIED | 6 passed, 5.2 s at `5cc2383` (`SELF_TEST_PRIVILEGED=1`, cgroup limits actually enforced) |
| Full suite | VERIFIED | 170 passed, 14.4 s at `5cc2383` — these are the **baseline-era** counts, kept as audit evidence; the post-fix suites (187 unit + 8 privileged) are in `production-readiness-report.md` §3 |
| Install path | VERIFIED | `scripts/install.sh --dev` recreates the venv and passes |
| Doctor | VERIFIED | `self doctor` reports capabilities; its `self browser install` hint referenced a nonexistent subcommand (later fixed) |
| Code size / layout | VERIFIED | `infrastructure/` core, workspace_manager, execution_runtime, networking, orchestration, storage, monitoring, security, api, browser |

## 2. Capability matrix (probed at baseline)

| Capability | Status | Evidence |
|---|---|---|
| Kernel namespaces (user/mount/pid/uts/ipc/net) | VERIFIED | `unshare` 2.38; private pidfs view (3 pids inside payload `/proc`) |
| cgroup v2 writable root | VERIFIED | cgroups created root-owned under `/sys/fs/cgroup/self-*` |
| Landlock | VERIFIED | ABI v2 active in payload (`landlock_apply: ABI v2 active`) |
| NoNewPrivs | VERIFIED | `NoNewPrivs: 1` in payload `/proc/self/status` |
| uid drop to 1000 | VERIFIED | payload `id` = uid 1000 |
| Veth + netns + ip routing | VERIFIED | per-workspace /30, `selfgw<hash>` veth pairs |
| iptables usable | VERIFIED | add/remove INPUT rules as root |
| SQLite WAL state | VERIFIED | `var/state/self.db`, integrity ok after SIGKILL |
| Chromium via npm packages | VERIFIED | Scenario B screenshot (later phase) |
| Passwordless sudo for control plane | VERIFIED | `sudo -n` works for the service user |

## 3. Documented vs verified behaviour (baseline snapshot)

| Documented claim | Baseline status | Notes |
|---|---|---|
| README capability table: all rows "verified" | PARTIALLY VERIFIED | most rows reproduced; "verified" marks predate this audit |
| README: `trust_intercepted_tls` default false | VERIFIED (code) | code default `False`; shipped `configs/self.toml` sets `true` explicitly with in-file rationale — docs (`operations.md`) describe this correctly |
| README CI: "9/9 gates passing" | DOCUMENTED | no GitHub Actions run evidence inspected at baseline (Phase 8 revisits) |
| `docs/architecture.md` module map | FAILED (at baseline) | named `storage/{artifacts,snapshots,objects,vector,postgres,redis}.py` and `security/landlock.py`, none of which exist (fixed in Phase 7) |
| architecture.md: exec logs under `artifacts/logs/…` | FAILED (at baseline) | real path `var/logs/<ws>/<exec>.log` (fixed in Phase 7) |
| `namespace_backend.py` reference to `docs/security-model.md` | FAILED (at baseline) | file did not exist (created in Phase 7) |
| cgroup limits "enforced" | VERIFIED | privileged tests + live OOM/EAGAIN probes |
| DNS service on gateway (`dns_port=5353`) | FAILED | `networking/dns.py` exists but is never imported; no DNS listener runs (documented as deliberate non-goal in Phase 7) |
| Snapshot/restore | VERIFIED | snapshot created (~930 B), restore recovered a deleted file (Scenario D) |
| Egress allowlist enforcement | VERIFIED | CONNECT to non-allowlisted host 403; allowlisted 200 |
| `max_concurrent` | DOCUMENTED | config value 1; enforcement observed (429 during parallel creates) |

## 4. Baseline defects found during the survey (later re-verified and fixed in Phase 7)

Severity at time of discovery. Full details in `reports/security-hardening-report.md`.

| ID | Severity | Summary |
|---|---|---|
| S-1 | HIGH | `use_network=false` executions ran in the **host** network namespace (fail-open) |
| S-2 | MED-HIGH | workspace /32 host route bypassed the blackhole: host services (sshd, rpcbind, metrics) reachable via the gateway address |
| S-3 | MED | proxy trusted the client `X-Self-Workspace` header (spoof → global allowlist) |
| S-4 | MED-LOW | numeric/IPv4-mapped/NAT64 spellings of denied IPs passed `check_address` |
| S-5 | MED | `_safe_extract` tar-slip (symlink + regular member wrote outside destination) |
| S-6 | MED | concurrent create race: duplicate `net_index`, literal `veth0` peer collisions, `_release_subnet` cross-deletes |
| S-8 | MED | API had no rate limit and no socket timeout |
| S-9 | LOW-MED | in-workspace DNS dead (`resolv.conf` pointed at the global gateway) |
| S-12 | LOW-MED | `limits.disk_quota_mb` never enforced |
| S-13 | MED | `pip install` fails inside workspaces (PEP 668, missing `--break-system-packages`) |
| S-14 | LOW | `/v1/browser` dropped `eval_script` |
| S-15 | MED | `scripts/recovery/recover.sh` deleted **live** workspaces' netns/cgroup/gateway |
| S-16 | CRITICAL | per-exec cgroup bind propagated through the shared mount group: 2^14–2^15 stacked mounts, exec latency 220 ms → 95 s, limits silently unenforced |

Non-defect findings recorded for the reports: FD-inheritance verified at code level only;
metrics listener binds all interfaces; `dns.py` is dead code; `docs/implementation-notes.md`
historical N-13…N-16 claims cross-checked.

## 5. Baseline performance (see `reports/performance-baseline.md` for the full table)

| Measurement | Value |
|---|---|
| API `GET /v1/workspaces` | median 1.5 ms (n=50) |
| `exec true` round trip | median 250 ms (n=10) before the S-16 degradation; 203 ms after the fix |

## 6. Verdict at baseline

The core isolation and enforcement model is sound and, where tested, real: namespaces, cgroup
enforcement, priv-drop, Landlock, allowlist egress and snapshot/restore all reproduced.  The
baseline nevertheless contained one critical availability/resource defect (S-16) and one
fail-open network defect (S-1), plus a long tail of hardening gaps (S-2…S-15).  Documentation
drift (architecture module map, log paths, missing security-model page) meant the docs could not
be used as evidence.  Phase 7 addresses every defect listed above; the final verdict lives in
`reports/production-readiness-report.md`.
