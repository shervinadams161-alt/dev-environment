# Production-readiness report — SELF dev-environment

**Date:** 2026-12-14 · **Branch:** `arena/15fd8d59-dev-environment` (base `d809f90`, head `da17f4c`)
**Auditor role:** Principal Infra / AppSec / Kernel / DevOps / SRE / QA (Phase 2 engagement).
**Companion documents:**
[`production-readiness-baseline.md`](production-readiness-baseline.md) ·
[`security-hardening-report.md`](security-hardening-report.md) ·
[`performance-baseline.md`](performance-baseline.md) ·
[`integration-test-report.md`](integration-test-report.md) ·
[`../docs/agent-integration-contract.md`](../docs/agent-integration-contract.md) ·
[`../docs/security-model.md`](../docs/security-model.md)

Status vocabulary: **VERIFIED** / **IMPLEMENTED** / **DOCUMENTED** / **BLOCKED** / **FAILED** /
**NOT TESTED**.  Nothing is VERIFIED without execution evidence from this engagement.

---

## 1. Executive verdict

**The system is production-ready for its intended shape: a single-host, loopback-bound sandbox
service for trusted-operator automation, with these documented caveats (§5).**  The core
isolation and enforcement claims of the project are real — namespaces, cgroup enforcement,
privilege drop, Landlock, allowlisted egress and snapshot/restore all reproduced on a live host —
but the baseline tree contained thirteen security/reliability defects (one critical), every one of
which is now fixed, tested and re-verified except the documented non-goals (in-workspace DNS,
metrics bind).  Documentation drift that made the docs unusable as evidence has been corrected.

## 2. Acceptance criteria scorecard

| # | Criterion | Status | Evidence |
|---|---|---|---|
| 1 | Reproducible security assessment | VERIFIED | `security-hardening-report.md`: per-layer matrix + 13 defect entries with repro commands and outputs |
| 2 | Execution isolation verified (namespaces, mount/pid, priv-drop, chroot, Landlock, NoNewPrivs, cgroup v2, kill/timeout, env) | VERIFIED | payload introspection (`/proc/self/cgroup`, `status`, pid count) + privileged suite 8/8; FD inheritance NOT TESTED (code-level `close_fds=True`) |
| 3 | Workspace isolation verified (fs, snapshot/restore, deletion, traversal, symlink, concurrency) | VERIFIED | Scenario A/D runs; tar-slip PoC + fix (S-5); 8-way create race (S-6) |
| 4 | Resource enforcement verified (memory/CPU/pids/disk) | VERIFIED | OOM at 128 MiB (`oom_killed=true` both network modes), EAGAIN at pids.max=64, cpu_quota timing, disk quota enforced at exec (S-12) |
| 5 | Network restrictions verified (netns, egress allowlist, DNS, private IPs, metadata, proxy identity, IPv4/IPv6, rebinding) | VERIFIED | Scenario C matrix incl. post-fix: spoof 403, host ports time out, 11 evasion spellings denied, rebinding denied |
| 6 | API control verified (auth, validation, limits, errors, rate limit, bind) | VERIFIED | 401/400/413/429 reproduced; token compare constant-time; loopback bind |
| 7 | Reproducible integration tests | VERIFIED | Scenarios A–E with workspace/artifact ids; 8 privileged tests automate the riskiest facts |
| 8 | Performance measurements | VERIFIED | `performance-baseline.md` — every number from a recorded run; unmeasured items explicitly NOT MEASURED |
| 9 | Recovery validated | VERIFIED | Scenario E; orphan-only `recover.sh` + 2 privileged regressions; S-16 storm cleanup reproduced (32,768 → 1 mounts) |
| 10 | Stable agent contract | VERIFIED | `../docs/agent-integration-contract.md`; examples executed against the live API during the audit |
| 11 | Updated docs | VERIFIED | architecture module map, log paths, security-model.md created, `self browser install` implemented, test counts checked by `scripts/check-doc-numbers.py` |
| 12 | Unresolved risks list | VERIFIED | §5 below + `security-hardening-report.md` §7 |

## 3. Defect ledger (all from this engagement)

| ID | Severity | Fix status | Regression |
|---|---|---|---|
| S-16 mount-propagation storm (limits unenforced, 220 ms → 95 s) | CRITICAL | VERIFIED fixed | mount-count invariant + privileged OOM/attach tests |
| S-1 offline exec ran in host netns | HIGH | VERIFIED fixed | Scenario C re-run |
| S-2 gateway /32 host-service bypass | MED-HIGH | VERIFIED fixed | live port probes (timeout) |
| S-3 proxy header spoofing / S-11 wildcard listener | MED | VERIFIED fixed | `test_security_fixes.py` + live spoof probe |
| S-4 IP spelling evasions | MED-LOW | VERIFIED fixed | 11-form unit matrix + live proxy probes |
| S-5 tar-slip | MED | VERIFIED fixed | 5 extraction tests incl. the PoC |
| S-6 create races | MED | VERIFIED fixed | 8-way race + lock test |
| S-8 API rate limit/timeout | MED | VERIFIED fixed | code path + burst behaviour |
| S-9 in-ws DNS (addressing bug / stub absent) | LOW-MED | addressing fixed; stub DOCUMENTED ABSENT | security-model non-goal |
| S-12 disk quota unenforced | LOW-MED | VERIFIED fixed | 2 unit tests |
| S-13 PEP 668 pip failure | MED | VERIFIED fixed | Scenario A pattern |
| S-14 eval_script dropped | LOW | VERIFIED fixed | unit cover |
| S-15 recovery deleted live workspaces | MED | VERIFIED fixed | 2 privileged recovery tests |

## 4. Test evidence summary

| Suite | Result |
|---|---|
| unit (`pytest tests/unit`) | **187 passed** (~9.8 s), incl. 23 security-fix regressions |
| privileged (`SELF_TEST_PRIVILEGED=1 pytest tests/integration`) | **8 passed** (6 resource-limit + 2 recovery) |
| doc-number checker (`scripts/check-doc-numbers.py`) | OK (19 routes, 187 collected) |
| integration scenarios A–E | all VERIFIED (see `integration-test-report.md`) |
| CI (GitHub Actions) | **VERIFIED all-green on this branch** — PR #2 (`arena/15fd8d59-dev-environment` → `main`), runs 49273353804/49273353841/49273353848: `repository structure and config`, `dependency surface is intentional`, `privileged surface is documented`, `sandbox safety defaults`, `secret scanning`, `unit tests 3.11`, `unit tests 3.12`, `integration tests (privileged)`, `documented behaviours hold`, `formatting and hygiene` — **10/10 pass**. The first attempt on this branch failed `repository structure and config` (stale `REPOSITORY_MAP.md` after the new files); fixed and re-run — evidence is the second run set, not a claim |

## 5. Unresolved risks and known limitations

1. **No in-workspace DNS** — proxy-only egress; direct-resolving tooling fails inside workspaces
   (documented non-goal; gateway DNS stub is the future option).
2. **Metrics endpoint binds `0.0.0.0:9464`** — must be firewalled on shared hosts.
3. **FD inheritance** verified at code level only (NOT TESTED live).
4. **`trust_intercepted_tls=true`** ships in `configs/self.toml` for this TLS-intercepting host;
   operators elsewhere must review it.
5. **Kernel/side-channel escapes** out of scope — SELF is not a VM.
6. **Browser cold start & multi-tenant load NOT MEASURED**; `max_concurrent=1` default bounds
   concurrency; capacity beyond it untested.
7. **`networking/dns.py` remains dead code** — kept for a future stub; not wired.

## 6. Recommendations (priority order)

1. Raise `limits.max_concurrent` in a staging host and benchmark capacity before multi-agent use.
2. Firewall or rebind the metrics port (or add `metrics.bind` next to `api.bind`).
3. Add a live FD-inheritance probe to the privileged suite.
4. Wire a minimal DNS stub on the gateway only if agent tooling needs direct resolution.
5. Run the full matrix on a second kernel line (5.19+ vs 6.1) before broader deployment —
   `memory.peak` reset semantics (≥5.19) back the per-exec attribution.

## 7. Change log of this engagement (focused commits)

| Commit | Content |
|---|---|
| `5cc2383` | (merge of `origin/arena/beaa36f9-dev-environment`, history preserved) |
| `e9a07a8` | S-16 mount storm + S-1 offline netns |
| `c15587a` | S-2/S-3/S-4/S-5/S-6/S-7/S-8/S-9/S-12/S-13/S-14/S-15 + runner stats attribution + 23 regression tests |
| `a12a566` | security-model.md, recovery tests, doc drift, CLI browser fix |
| `8381dcb` | the six deliverables |
| `da17f4c` | REPOSITORY_MAP.md regenerated (CI gate) |

No force-pushes; all work is on the session branch `arena/15fd8d59-dev-environment`; `main` was
never modified without approval.
