# SELF — Progress Report

**Status as of 2026-12-13.** This file is the running record of the autonomous
inspect → analyse → plan → implement → test → fix → retest → document loop. Every claim below is
marked with how it was established:

| Mark | Meaning |
|---|---|
| **V** | Verified — executed here, output observed |
| **D** | Documented — written down deliberately, not independently executed |
| **L** | Limitation — known and stated rather than hidden |
| **B** | Blocked — cannot be done in this environment; reason recorded |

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
`reports/network-audit.md`, `reports/security-audit.md`, `reports/architecture.md`.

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
| Tests | `tests/unit/test_api.py` (25), `tests/unit/test_cli.py` (11) |
| Mark | **V** — 15 endpoints over real HTTP against a real workspace |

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

---

## 3. Test suite

```
$ scripts/run-tests.sh                 # unit: no root, no network
62 passed, 5 skipped in 4.87s

$ scripts/run-tests.sh --all           # + privileged integration
5 passed in 3.91s
```

The 5 skipped-by-default tests are the ones that would have caught § N-15 — they allocate past a cgroup
limit, assert the payload is in its own cgroup, and assert no host secret leaks. They are skipped by
default only because they need root; the skip reason says so, so a green default run never implies
root-level verification that did not happen.

`pytest` could not be installed system-wide (PEP 668 — correctly refused) so a project venv is used,
which is also the reproducible answer.

Tests are grouped by the behaviour they prove, not by file. Privileged tests (cgroups, netns) are
marked `privileged` and **skipped by default**, so a green run never implies root-level verification
that did not happen — the skip reason says so.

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
| Automated tests | 62 unit + 5 privileged integration; privileged ones explicitly skipped rather than faked |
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

Ordered by value, with the reason each is next:

1. **Unified API** (`infrastructure/api/server.py` on 8420, `api/cli.py` exposing `self`) — no agent can
   use any of this without it. Highest value remaining.
2. **Pin `requirements*.txt`** and add `scripts/install.sh` + `scripts/run-tests.sh` — the task asks
   for reproducible install; it is currently reproducible by convention, not by script.
3. **Ops docs** (`docs/operations.md`, `docs/api.md`) and a `docs/troubleshooting.md` from the
   `implementation-notes.md` failure catalogue.
4. **Debt cleanup** (`reports/implementation-notes.md`): `cgroups.py::_write` dead branch, unused
   `NETNS_PREFIX_GW`, unused imports in `manager.py`, private `WorkspaceHandle` attributes,
   `provision.py`'s inline `__import__("time")`.
5. **Port the `/tmp` probe harnesses into `tests/integration/`** so verification is repeatable instead
   of living in scratch files.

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
