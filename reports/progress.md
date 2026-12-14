# SELF — Progress Report

**Status as of 2026-12-14 — Phase 2 complete and reviewed.** This file is the running record of the
autonomous inspect → analyse → plan → implement → test → fix → retest → document loop. The final
state of the project is: 16 findings fixed or documented (S-1…S-16), 187 unit tests + 8 privileged
integration tests green, and a production-readiness verdict of **READY WITH MINOR LIMITATIONS** with
all 12 acceptance criteria VERIFIED (the limitations are documented caveats, not unmet criteria) —
see
[`reports/production-readiness-report.md`](production-readiness-report.md) and
[`reports/documentation-consistency-report.md`](documentation-consistency-report.md). Every claim
below is marked with how it was established:

| Mark | Meaning |
|---|---|
| **V** | Verified — executed here, output observed |
| **D** | Documented — written down deliberately, not independently executed |
| **L** | Limitation — known and stated rather than hidden |
| **B** | Blocked — cannot be done in this environment; reason recorded |

From Phase 2 onward the full status vocabulary is used in words, and older rows keep the short
marks above: **VERIFIED** (executed here with recorded evidence), **IMPLEMENTED** (code exists and
passes its tests, but the specific end-to-end scenario was not executed), **DOCUMENTED** (written
down deliberately, not independently executed), **NOT TESTED** (no evidence either way; explicitly
recorded so a green run cannot imply it), **BLOCKED** (cannot be done in this environment; reason
recorded), **FAILED** (executed and did not meet its criterion).

Nothing in this report is copied from upstream projects' documentation. Where a design follows
prior art (Firecracker/E2B, gVisor, `devcontainer.json`, OTel, Prometheus), the report says so and
then states what was actually built and tested **here**.

---

## 1. Environment, verified before any change

| Fact | Value | Mark |
|---|---|---|
| OS / kernel | Debian 12, kernel `6.1.158+` | V |
| CPU | 2 vCPU @ 2.60 GHz | V |
| RAM | 3.85 GiB, **no swap** | V |
| Disk | 21 G ext4, 18 G free | V |
| Privileges | `sudo` available; root only where SELF explicitly needs it | V |
| Namespaces | mount, pid, net, uts, ipc — all usable | V |
| Networking | `eth0 169.254.0.21/30`, no IPv6, TLS intercepted by `O = E2B, CN = E2B Proxy CA` | V |
| cgroup v2 | unified, rw, controllers `cpuset cpu io memory hugetlb pids` | V |
| Landlock | ABI v2 | V |
| KVM | **absent** (`/dev/kvm` does not exist) | V |
| Container runtime | **absent** (no docker/podman) | V |
| apt | **unreachable** — mirrors blocked | V |
| PyPI / npm / GitHub | reachable through the allowlisting gateway | V |

Full detail: `reports/environment-audit.md`, `reports/hardware-inventory.md`,
`reports/network-audit.md`, `reports/security-audit.md`, `docs/architecture.md`.

### Architectural consequence of "no KVM, no container runtime"

The upstream research (user-supplied) recommends Firecracker microVMs via E2B, or gVisor where KVM is
absent. **Neither is possible here**: no KVM, no container runtime, no apt to install `runsc`.
SELF therefore implements isolation from primitives the kernel *does* give us:

- **namespaces** — mount/pid/net/uts/ipc per workspace;
- **cgroup v2** — CPU quota, memory limit, pids limit, `cgroup.kill` teardown;
- **Landlock** — filesystem access rules for the payload;
- **network namespace + blackhole routing** — the sandbox has no route except one `/32` gateway, and
  that gateway is SELF's own allowlisting proxy.

This is weaker than a microVM against a **kernel** exploit, and the report says so (see §7). It is
strong against what an AI agent actually does by accident: deleting files, spawning forks, eating
memory, and reaching the network.

---

## 2. What is implemented and verified

Component status. "Verified" means a test or a probe exercised the behaviour and the output was read.

### Component 1 — Foundation

| | |
|---|---|
| Code | `infrastructure/core/` — `errors`, `redact`, `ids`, `paths`, `config`, `logging`, `environment` |
| Config | `configs/self.toml` (typed dataclass tree, `SELF_*` overrides, validated once at startup) |
| Tests | `tests/unit/test_monitoring.py` exercises config loading indirectly; core has inline probes |
| Health | `check_disk`, `check_profiles` |
| Mark | **V** — config loads, validates, and masks secrets in `to_dict()` |

Structured JSONL logging exists with rotation, but **was never called** until this phase (§ N-13).

### Component 2 — Workspace manager (lifecycle + resource limits)

| | |
|---|---|
| Code | `infrastructure/workspace_manager/` (`models`, `manager`), `infrastructure/storage/sqlite.py` |
| Tests | lifecycle probes: create / stop / start / persist / snapshot / restore / gc / remove |
| Health | `check_database` |
| Mark | **V** — all eight lifecycle transitions pass; state survives restarts (SQLite, WAL) |

CPU quota, memory limit and pids limit are enforced by cgroup v2 — **but only after a critical fix**
(§ N-15). Until 2026-12-13 the limits were configured and *not* applied: the control plane attached the
`unshare` wrapper pid instead of the payload, so a 256 MiB workspace could allocate 400 MB and
`memory.peak` stayed at 0. Verified after the fix:

```
inside:     0::/self-ws-<id>          (the payload is in its own cgroup)
100MB       accepted
400MB       OOM-killed   (memory.events: oom_kill 4, max 70)
memory.peak 268435456 = the configured 256 MiB
```

The earlier line in this report claiming verification was wrong, and has been corrected rather than
quietly deleted.

### Component 3 — Execution runtime

| | |
|---|---|
| Code | `infrastructure/execution_runtime/` (`backend`, `namespace_backend`, `runner`, `cgroups`, `env`) |
| Mark | **V** — 9/9 sandbox checks pass; timeouts enforced; output capped; every execution audited |

- cwd inside the sandbox is `/workspace`; the host filesystem is not reachable.
- Timeouts kill the process group; `timed_out` and `oom_killed` are recorded per execution.
- Environment is rebuilt from scratch (`env -i`) and handed over via `/run/self-env` owned by the
  payload uid — no host variable leaks in.

### Component 4 — Controlled internet

| | |
|---|---|
| Code | `infrastructure/networking/` (`policy`, `netns`, `proxy`, `dns`) |
| Config | `configs/egress-allowlist.toml` |
| Mark | **V** for allow/deny; **L** for DNS (see below) |

Verified table (reproduced in `reports/implementation-notes.md` N-11):

```
https://pypi.org/simple/pyyaml/            OK 200
https://registry.npmjs.org/left-pad        OK 200
https://github.com                         OK 200
https://example.com/                       DENIED 403 (not in allowlist)
http://169.254.169.254/latest/meta-data/   DENIED 403 (denied network 169.254.0.0/16)
http://10.0.0.1/                           DENIED 403 (denied network 10.0.0.0/8)
host sshd:22 / rpcbind:111                 EHOSTUNREACH (no route)
1.1.1.1:443                                timeout (blackhole)
```

Private, loopback, link-local and CGNAT ranges are denied **in code**, so adding them to the TOML
cannot open them. `StubResolver` exists but is not exercised end-to-end — stated as **L**, not claimed.

### Component 5 — Toolchain profiles

| | |
|---|---|
| Code | `infrastructure/orchestration/` (`profiles`, `installer`), `environments/*/profile.toml` |
| Mark | **V** for 13 profiles loading and validating; **L** for languages whose toolchains cannot be fetched here |

13 profiles are present. Where a toolchain cannot be installed (no apt, no compiler download), the
profile declares it instead of pretending. `check_profiles` reports the count at runtime.

### Component 6 — Isolated browser automation

| | |
|---|---|
| Code | `infrastructure/browser/` (`provision.py`, `driver.py`, `driver.mjs`) |
| Runtime | `@sparticuz/chromium@131.0.1` + `playwright-core@1.49.1`, staged into `var/images/browser` (~256 MB) |
| Mark | **V** — screenshots produced and archived |

```
data: page         ok   341 ms
https://github.com ok   921–1037 ms   (renders unstyled: CDN hosts blocked by the provider)
https://pypi.org/  ok   427–434 ms
```

Three bugs found only by using it: silent archiving no-op, Chromium's TLS trust, and a log-directory
layout mismatch. Details in `reports/implementation-notes.md` N-12.

**L** Chromium runs inside the same sandbox as the code; it is not a separate trust domain.

### Component 7 — Monitoring, tracing, logs

| | |
|---|---|
| Code | `infrastructure/monitoring/` (`metrics`, `tracing`, `logs`, `health`, `server`) |
| Mark | **V** |

```
/metrics     200  Prometheus text, 48 lines, 15 live cgroup series
/-/healthy   200
/healthz     200  6/6 checks ok (database, disk, cgroups, gateway, profiles, browser)
tracing      4 spans, correct nesting, W3C ids
logs         147 streams aggregated, filtered search
tests        26 passed in 0.7 s (no root, no network)
```

**D** No Prometheus/Grafana server is installed (none reachable); the exposition format is served and
is consumable by any scraper. **D** Spans are local JSONL — no OTLP collector. `SpanExporter` is the
seam where one would plug in.

Three bugs found by testing, including a metric that silently counted all events ever (§ N-13).

### Component 8 — Unified API

| | |
|---|---|
| Code | `infrastructure/api/{server,cli,__init__}.py` |
| Docs | `docs/api.md` |
| Tests | `tests/unit/test_api.py` (35), `tests/unit/test_cli.py` (14) |
| Mark | **V** — 19 routes, exercised over real HTTP against a real workspace |

`POST /exec` takes an argv array; a `command` string is refused with `400 invalid_argv`. A bearer token
is compared in constant time, and the server refuses to bind a non-loopback address without one. Errors
are structured and never leak internals; a non-zero command exit is HTTP 200. Five pre-existing bugs
surfaced here, one of which (logging able to crash the operation it describes) had been latent since the
first commit.

### Component 9 — Storage and databases

| | |
|---|---|
| Code | `infrastructure/storage/sqlite.py` |
| Mark | **V** for SQLite; **B** for external servers |

SQLite (WAL, thread-local connections, audit table, schema version 1) backs all durable state:
workspaces, executions, audit events, artifacts, snapshots.

**B** PostgreSQL / Redis / Qdrant / MinIO: no apt, no container runtime, and their official binaries
are not fetchable through this allowlist. PyPI wheels (`pgserver`, `redislite`) exist and
`configs/self.toml` already carries the flags, but enabling them is a decision with a real cost in
memory (3.85 GiB total) and is **not claimed as done**.

### Component 10 — Repository metadata, CI and recovery tooling

| | |
|---|---|
| Code | `scripts/bootstrap.sh`, `scripts/recovery/recover.sh`, `.github/workflows/{validate,security,test}.yml` |
| Docs | `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `LICENSE`, `.editorconfig`, `.env.example` |
| Mark | **V** — every workflow check was executed locally before being committed |

The repository is now evaluable by someone who has never seen it: `scripts/bootstrap.sh` answers "can
this host run SELF, and if not which capability is missing and why" **before** anything installs, with
exit code 0/1 and a `--json` mode. It is deliberately separate from `install.sh` — what is *possible*
and what was *done to the machine* are different claims and should not share a script.

`scripts/recovery/recover.sh` diagnoses five categories of crash debris in dependency order (mounts →
network → cgroups → stale state → runtime dirs) and repairs only after showing what it found. It was
verified against real debris: it found four leftover `self-ws-*` cgroups from a crashed test run,
reported "1 category of debris found", removed all four, and re-ran clean.

**Three findings from writing the CI checks**, each a real defect rather than a style point:

1. `infrastructure/execution_runtime/namespace_backend.py` hand-built `["sudo", "-n", "--"]` instead of
   using the audited chokepoint in `core/environment.py`, bypassing its `sudo_works()` precheck. Fixed
   by adding `privilege_prefix()` to the canonical module and deleting the duplicate. The security
   workflow now asserts the invariant structurally ("only one module may spawn sudo") rather than by
   grepping for the word, which produced two false positives on docstrings and a deny-list.
2. `recover.sh` counted debris with `PROBLEMS=$((PROBLEMS+1))` **inside a `cmd | while read` loop** — a
   subshell, so every increment was discarded and the script announced "Nothing to repair" while
   printing four leftover cgroups. A sh-to-`dash` semantics bug invisible in review.
3. A `python3 - <<'PY'` heredoc followed by `||` fallbacks made the shell read the *rest of the script*
   from the heredoc's stdin, so sections 5 and the entire repair path never executed. Replaced with a
   `mktemp` snippet executed as a file.

All three were caught by *running the script and reading the output*, not by reviewing it.

---

---

## 3. Test suite

Measured, not estimated (numbers are as of this phase — 2026-12-13, before the security-fix batch;
the current suites are **187 unit + 8 privileged**, measured again below and in the Phase 2 section):

```
$ .venv/bin/python -m pytest tests -q
132 passed, 6 skipped in 6.89s

$ SELF_TEST_PRIVILEGED=1 .venv/bin/python -m pytest tests/integration -q
6 passed in 4.88s
```

| Module | Tests | Proves |
|---|---|---|
| `tests/unit/test_api.py` | 35 | routing, auth, error mapping, **file-read path containment incl. symlink escape**, usage reporting |
| `tests/unit/test_cli.py` | 14 | option hoisting, exit codes, argv splitting at `--` |
| `tests/unit/test_core.py` | 38 | every capability probe is a total function that agrees with independent observation; config refuses unsafe defaults; `Settings` is immutable |
| `tests/unit/test_monitoring.py` | 26 | Prometheus exposition validity, audit window arithmetic, log aggregation |
| `tests/unit/test_storage.py` | 19 | schema, WAL, transaction rollback, per-thread connections, audit ordering/pruning, **corruption behaviour**, concurrent writers |
| `tests/integration/test_resource_limits.py` | 6 | isolation, memory/pid limits applied, no host secret leakage, timeouts, **no cgroup leaked on removal** |

### A production bug found by reading the log, not by a test

`reports/implementation-notes.md` **N-16**: every removed workspace leaked its cgroup. The log said
`cgroup.destroy_deferred … rmdir: Device or resource busy` on an ordinary deletion — a WARNING whose
wording ("deferred") implied the kernel would finish later. It never does.

Cause: the runner bind-mounts the workspace cgroup into the rootfs at `root/self-cgroup` (§ N-15), and a
mounted cgroup cannot be removed. `remove()` destroyed the cgroup before anything unmounted it, so the
mount always outlived the removal. Fixed by releasing mounts under the workspace root first, in both
`stop()` and `remove()`.

**My first fix was wrong, and the suite still passed.** I assumed `cgroup.kill` reaps asynchronously and
added a polling wait plus tests. Everything was green with the wait removed, which is what forced the
check. Measuring directly settled it: `echo 1 > cgroup.kill; cat cgroup.procs` printed **empty** and
`rmdir` returned 0 — kill is synchronous here. The speculative code was reverted.

The final test was only trusted once it **failed against the reverted ordering** with the exact
`cgroup removal deferred` warning in the captured log. Three cycles of create → 3×execute → remove now
leave `/sys/fs/cgroup` empty, and `scripts/recovery/recover.sh` reports "Nothing to repair" after normal
use.

### Two tests that were wrong, and what they taught

Writing `test_core.py` and `test_storage.py` produced findings rather than just coverage:

1. **A test that could not fail.** `test_public_bind_without_a_token_is_refused` passed while the guard
   was deliberately disabled — my first mutation hit a different `raise ConfigError` in the same file.
   The test was fine; the *verification method* was not. Re-targeting the mutation (`if False and not
   loopback`) made the test fail as it should, which is the only evidence that a test has teeth. A test
   is not proven until it has been seen to fail.
2. **Corrupting the main SQLite file does not corrupt the database.** Writing 2 KB of garbage over
   `self.db` left `integrity_check()` reporting `ok`, because the schema and committed pages live in the
   `-wal` file and SQLite replays it. The test was rewritten to *document* WAL recovery (a real
   operational fact: a truncated main file is often recoverable) and a second test proves the genuinely
   unrecoverable case fails **loudly at open** with `StorageError`, rather than being treated as an empty
   database — which would orphan every workspace while health checks stayed green.

The skipped-by-default tests are the privileged integration ones (6 at this phase; 8 as of Phase 2 —
the original 6 resource-limit tests plus 2 recovery regressions). They are the ones that would have
caught § N-15 and § N-16: they allocate past a cgroup
limit, assert the payload is in its own cgroup, assert no host secret leaks, and now also reproduce
the SIGKILL-recovery case (Scenario D). They are skipped by
default only because they need root; **the skip reason says so**, so a green default run never implies
root-level verification that did not happen.

`pytest` could not be installed system-wide (PEP 668 — correctly refused) so a project venv is used,
which is also the reproducible answer.

### End-to-end verification against the running server

Unit tests exercise the router in-process. The following were run against the live API on
`0.0.0.0:8420` with a real workspace, because "the handler returns 200" and "the sandbox enforces the
limit" are different claims:

| Check | Request | Observed |
|---|---|---|
| Limits actually applied | `POST /exec` allocating 80 MB | `memory_peak_bytes: 86,921,216` in `/usage` afterwards |
| CPU accounted | same | `cpu_usage_usec: 105,104` |
| Isolation active | same | stderr: `landlock_apply: ABI v2 active` |
| File read | `GET /files?path=src/app.py` | `{"size":10,"content":"print(42)\n"}` |
| Traversal refused | `GET /files?path=../../../../etc/passwd` | `403 path_outside_workspace` |
| Symlink escape refused | `ln -sf /etc/passwd escape.txt`, then read `escape.txt` | `403 path_outside_workspace` |
| Binary refused | `GET /files?path=blob.bin` | `415 binary_file` with `size` |
| Usage before exec warns | `GET /usage` on a fresh workspace | `memory_peak_bytes: 0` plus an explicit warning naming § N-15 |

Those seven rows are the difference between "implemented" and "verified".

---

## 4. Engineering rules — how they are honoured

| Rule | How |
|---|---|
| Inspect before installing | Five audit reports were written before any package was installed |
| Config separate from code | `configs/self.toml` + `SELF_*`; no module reads `os.environ` except `core/config.py` |
| Typed interfaces | dataclasses with `slots=True`, `frozen=True` for values, protocols for seams |
| Structured logging | JSONL with `event`, `workspace`, redaction; now actually wired (§ N-13) |
| No duplicate logic | One egress policy object; one settings tree; one span exporter interface |
| Minimal pinned deps | Runtime is **stdlib only**; browser runtime is the single exception and is pinned and hashed |
| Automated tests | 187 collected unit tests pass (0 skipped) + 8 privileged integration tests — all 8 are skipped without `SELF_TEST_PRIVILEGED=1` and pass with it; privileged ones are explicitly skipped rather than faked |
| Reproducible install | Venv-based; versions pinned in `requirements*.txt` (see §6) |
| Back up before overwriting | `.bak` copies taken before editing existing configs |
| Meaningful commits | One commit per component; each commit message states what was verified |

---

## 5. Known limitations

1. **Kernel-shared isolation.** Namespaces + cgroups + Landlock are not a microVM. A kernel bug allows
   escape. Firecracker/gVisor is the correct answer and is impossible here (no `/dev/kvm`, no apt).
2. **No external database servers.** PostgreSQL, Redis, Qdrant, MinIO are not running. SQLite only.
3. **Single host, 2 vCPU, 3.85 GiB, no swap.** Concurrency is real but small; `max_concurrent`
   defaults to 1. Two simultaneous heavy workspaces will contend for memory.
4. **Chromium shares the sandbox trust domain.** A compromised page runs with the same privileges as
   the code under test.
5. **TLS verification is relaxed for the sandboxed browser** (`browser.trust_intercepted_tls`, logged
   on every use) because the provider intercepts TLS and Chromium cannot be given the CA. curl,
   python and node *do* verify normally.
6. **GitHub renders unstyled** — its CDN hosts are blocked by the provider, not by SELF policy.
7. **DNS resolver is not exercised end-to-end.** `StubResolver` exists and is documented as unproven.
8. **No OTLP exporter / no Prometheus server.** Formats are correct; collectors are absent.
9. **apt is unusable**, so system-level toolchains (gcc for some profiles, JDK, etc.) depend on what
   is already on the image.
10. **Host-level cgroup creation needs `sudo`** — a documented privilege requirement, not a
    workaround.

---

## 6. Next steps

The previous version of this section listed the unified API, install scripts, pinning and docs as
"next". All four are done (§2). What genuinely remains, in value order:

1. **A real microVM backend is impossible here and stays impossible.** No `/dev/kvm`, no container
   runtime, no apt. The namespace backend is the ceiling of what this host can verify. Any claim of
   VM-grade isolation would be a lie; `SECURITY.md` states the residual risk as kernel-level escape.
2. **Browser isolation is the weakest boundary.** Chromium must disable its own sandbox to start as an
   unprivileged uid inside the namespace sandbox, so a Chromium renderer bug is a full compromise of
   that workspace. It is still inside the cgroup and netns, so blast radius is bounded, but it is the
   component with the largest attack surface. Documented; not fixable without user namespaces for
   Chromium, which the kernel config does not offer.
3. **TLS interception** means external HTTPS is unverifiable from inside a workspace. Chromium ignores
   `SSL_CERT_FILE`, and its NSS trust store cannot be provisioned without apt. Currently an explicit,
   logged opt-in (`browser.trust_intercepted_tls`, default `false`).
4. **Data services (PostgreSQL, Redis, Qdrant, MinIO) are absent.** Not installed and not emulated.
   SQLite is the real, tested store. Installing servers that cannot be memory-managed on a 3.8 GiB
   no-swap host would be worse than not installing them.
5. **GPU: not present, not claimed.** The scheduler has no GPU allocation path.
6. **Test coverage gaps that are real and named:** no test starts Chromium end-to-end in CI (the
   bundle is 256 MB and unreachable in the build sandbox); snapshot restore is exercised manually, not
   in `pytest`; concurrency > 1 is untested because the host cannot host it honestly.
7. **`docs/` subdirectories** (`architecture/`, `networking/`, …) do not exist. Three documents cover
   the material. Creating empty directories to look complete is explicitly out of scope.

---

## 7. Honest summary

Seven of eight components have working, verified implementations for the parts this environment
permits. The two most consequential gaps are structural, not oversights: **no KVM/container runtime**
(so isolation is namespace-based, not VM-based) and **no reachable database or monitoring servers**
(so storage is SQLite and metrics are exposition-only).

The pattern worth noting is where the bugs were. Every significant defect in the last four phases was
found by **running the thing and looking at the output**, and none would have been caught by checking
that installation succeeded:

* a screenshot path that pointed at a directory that did not exist on the host;
* a TLS trust store that was correct but that Chromium does not read;
* a metric that matched every row forever because `'T' > ' '`;
* a log aggregator pointed at a directory nobody writes to;
* a logging call that could crash the operation it was describing;
* **and the serious one: resource limits that were configured on a cgroup containing no process**, so a
  256 MiB workspace could allocate 400 MB. That one survived every phase because "the limit is
  configured" had been silently treated as "the limit is enforced". It took allocating past the limit
  to see it, which is now a test.

That last finding is the honest headline of this build: the isolation architecture was sound from early
on, but *proof* of enforcement was missing for most of it.

---

## Phase 2 — production-readiness, security hardening & end-to-end validation (2026-12-14)

Full engagement on this branch; deliverables are the six documents listed in
`reports/production-readiness-report.md`.  Headline results, with the status vocabulary defined
at the top of this file:

* **VERIFIED** — Baseline reproduced: 164 unit + 6 privileged tests green at `5cc2383`; every
  README capability claim re-probed (see `reports/production-readiness-baseline.md`).  These are
  baseline-era counts, kept as audit evidence; the current suites are below.
* **VERIFIED** — 16 findings (S-1…S-16) catalogued in 13 defect entries (S-3/S-11 share one; S-7 browser
  sandboxing is a documented non-goal; S-10 was a dead-code cleanup): 12 entries fixed and
  re-verified in this pass — critical **S-16** (mount-propagation storm: 2^14 stacked cgroup2
  mounts, exec
  220 ms → 95 s, limits silently unenforced) and high **S-1** (offline exec in the host netns)
  lead the list — and S-9 partially fixed (per-workspace `resolv.conf` wiring) with the
  in-workspace DNS stub a documented non-goal.  Fix verification for each: `reports/security-hardening-report.md`.
* **VERIFIED** — Post-fix suites: **187 unit (0 skipped) + 8 privileged** green
  (`scripts/check-doc-numbers.py` OK; privileged run requires `SELF_TEST_PRIVILEGED=1`).
* **VERIFIED** — Scenarios A–E all VERIFIED on the post-fix tree (`reports/integration-test-report.md`).
* **VERIFIED** — Performance recorded with no invented numbers (`reports/performance-baseline.md`):
  API 1.5 ms median, exec 203 ms median (n=20), create 637 ms, OOM enforced at 128 MiB.
* **NOT TESTED** (explicitly, not silently) — browser cold start and multi-workspace capacity
  (lifecycle `max_concurrent=1`), log rotation and egress throughput: no benchmark executed.
* **DOCUMENTED** — `docs/security-model.md` created (it was referenced but missing) and every
  doc-drift item fixed; `docs/agent-integration-contract.md` is the stable v1 contract (live-checked
  against a running API); MCP evaluated and kept as an optional adapter, HTTP is the primitive.
* **VERIFIED** — CI: PR #2 (this branch → `main`) is open with **10/10 checks green** on the final
  implementation head `4541594` (runs 49273967490/496/7568); two earlier pushes failed only the
  `repository structure and config` gate on a stale generated `REPOSITORY_MAP.md`, both recorded
  in `reports/production-readiness-report.md` §3.

**Final production-readiness verdict: READY WITH MINOR LIMITATIONS** — all 12 acceptance criteria
VERIFIED (`reports/production-readiness-report.md` §2); the "minor limitations" are the five
documented caveats listed immediately below (S-7 browser sandboxing and the rest), not unmet
criteria.

**Known limitations carried forward (must survive any future edit):**

1. **No direct DNS resolution inside workspaces** — proxy-only egress (`NO_PROXY=""`);
   a gateway DNS stub is the future option (S-9 residual, `docs/security-model.md` non-goal).
2. **The Prometheus metrics endpoint binds `0.0.0.0:9464`** — firewall it on shared hosts.
3. **FD inheritance is code-verified only** (`close_fds=True`) — no live leak probe executed
   (**NOT TESTED**).
4. **Browser cold start and multi-workspace capacity are NOT MEASURED.**
5. **Kernel escape and side-channel isolation are outside the security guarantees**
   (`docs/security-model.md` non-goals).

The lesson from the prior phases held: "configured" is not "enforced" — and this pass added its
mount-table twin: "bind-mounted once" is not "bind-mounted safely on a shared tree".
