# Implementation Notes — failure modes found and fixed

> **HISTORICAL RECORD.** Defects and test counts (26 passed, then 51 passed) are as of the early
> build phases on `main`-line history and are kept unchanged as evidence. The final suites are
> 187 unit + 8 privileged — see `reports/documentation-consistency-report.md`.

This file records defects discovered *while building* SELF, because several were only visible by actually
running the system.  Each entry states the symptom, the root cause, the fix, and the regression guard.

---

## N-1 — `sudo` resets the environment (sandbox could not start)

**Symptom** `self-entry.sh: SELF_ROOT: missing` for every execution.
**Cause** The entry script read its configuration from environment variables, but `sudo` (default
`env_reset`) drops them.
**Fix** All values are passed as **positional arguments**; the *payload* environment travels in a generated
env-file that is sourced inside the chroot after `env -i`.
**Guard** `tests/integration/test_sandbox.py::test_env_is_scrubbed` plus every sandbox test.

## N-2 — Landlock denied `exec` for every binary

**Symptom** `PermissionError: [Errno 13]` from `os.execvp` immediately after
`landlock_apply: ABI v2 active`.
**Cause** The ruleset handled `EXECUTE`/`READ_FILE` but only the *write* paths were given rules, so those
rights were denied by omission.  Landlock unions the rights of every rule that is an ancestor of the
access, so read+execute must be granted explicitly for `/`.
**Fix** Add `/` with `READ|EXECUTE`, then add write-shaped rights only for the workspace tree, `/tmp`,
`/run`, `/dev`, `/home/dev`, `/usr/local`.
**Guard** `tests/integration/test_sandbox.py::test_landlock_allows_run_blocks_etc`.

## N-3 — No PID namespace: the payload could see host processes

**Symptom** `/proc/1/comm` reported `systemd`; `ps` listed host processes.
**Cause** The backend built an argv that ran the entry script directly — `unshare` was never invoked, so
the script ran in the *host* mount/PID namespace (a real isolation failure, and the reason an early
development run left mounts in the host namespace).
**Fix** The argv now begins with `unshare --mount --pid --fork --uts --ipc --propagation private --`.
**Guard** `tests/integration/test_sandbox.py::test_pid_isolation`.

## N-4 — Workspace tree was read-only for the sandbox uid

**Symptom** `cannot create /workspace/probe.txt: Permission denied`.
**Cause** The repository is owned by uid 1001 while the payload runs as uid 1000.
**Fix** The preparer chowns exactly the writable trees (project, overlay upper/work, logs, tmpfs mounts,
`/home/dev`, `/usr/local`) to the sandbox uid/gid.
**Guard** `tests/integration/test_sandbox.py::test_workspace_is_writable`.

## N-5 — `/dev/null` was not writable

**Symptom** `sh: cannot create /dev/null: Permission denied` from ordinary shell redirects.
**Cause** The write allowlist named individual device nodes; `sh` opens `/dev/null` with `O_CREAT`, which
needs `MAKE_REG` in the parent directory.
**Fix** Grant write rights on the whole `/dev` directory (it is a private directory containing only the
fixed device nodes and a tmpfs `/dev/shm`).
**Guard** `tests/integration/test_sandbox.py::test_dev_null_usable`.

## N-6 — Workspace could reach host services (`sshd`, `rpcbind`)

**Symptom** From a workspace namespace, TCP to the host's `169.254.0.21:22` and `:111` succeeded, despite
the workspace having "its own" network namespace.
**Cause** The workspace's default route pointed at the gateway address on the host, and the Linux *weak
host model* answers ARP for **any** local address on the receiving interface.  Policy routing
(`ip rule from … lookup`) did not help (the packet never leaves layer 2) and `proxy_arp=0` did not help
either — both were tested and rejected.
**Fix** Per-workspace **blackhole routes** for `10/8`, `172.16/12`, `192.168/16`, `100.64/10` and
`169.254/16`, plus an explicit `scope link` `/32` route for the gateway.  The gateway address is also
reassigned into a documentation-safe /16 so the blackholes cannot swallow it.
**Guard** `tests/integration/test_network_isolation.py::test_host_services_unreachable`.

## N-7 — `ip link add … peer name` failed at 15 characters

**Symptom** `Error: argument "self-probe-veth-b" is wrong: "name" not a valid ifname`.
**Cause** Linux `IFNAMSIZ` is 16 including the NUL — interface names are limited to 15 characters.
**Fix** Deterministic 14-character names (`selfgw<sha256[:8]>`); probe names shortened to `selfpva/selfpvb`.
**Guard** `tests/unit/test_netplan.py::test_interface_name_length`.

## N-8 — Gateway `/32` route rejected with "Device for nexthop is not up"

**Symptom** `ip route replace <gw>/32 dev veth0` → `Error: Device for nexthop is not up`.
**Cause** Two independent causes were found: (a) a stale host-side `veth0` from an interrupted run was
moved into the new namespace instead of the new peer (fixed by destroying any previous instance and
deleting stray peers before creating); (b) the route was installed **before** the namespace had its
address configured — the setup steps were executed in the wrong order.  Ordering is now: bring up
`lo` → bring up `veth0` → add address → default route → gateway `/32` → blackholes.
**Guard** `tests/integration/test_network_isolation.py::test_routes_present`.

## N-9 — `KeyError: "Attempt to overwrite 'args' in LogRecord"`

**Symptom** Logging raised while recording an execution.
**Cause** `extra={"args": …}` collides with a reserved `LogRecord` attribute.
**Fix** Renamed to `exec_args`; the formatter also skips reserved keys.
**Guard** `tests/unit/test_logging.py::test_reserved_keys`.

## N-10 — Probe reported "veth unsupported" although veth worked

**Symptom** `NetworkManager.available()` returned `False` while manual veth creation succeeded.
**Cause** Same 15-character limit as N-7 in the *probe* (not the implementation).
**Fix** Short probe names.
**Guard** `tests/unit/test_environment.py::test_veth_probe`.

---

## Lessons applied elsewhere

* **Probe, don't assume.** Every capability (netns, veth, cgroup, Landlock, KVM, `runsc`) is probed and
  reported with a reason; adapters that cannot work here say so instead of failing later.
* **Verify the boundary, not the exit code.** Each isolation claim has a black-box test that tries to
  cross it (read `/etc/shadow`, connect to metadata, signal host PIDs, fork-bomb).
* **Cleanup is a feature.** `scripts/cleanup-mounts.sh` exists because development *will* be interrupted;
  it reconciles mounts, netns, cgroups and disposable rootfs without touching project data.

## N-11 — Workspace egress silently timed out (stale veth + ARP)

**Symptom** A workspace could not reach its own gateway (`10.77.0.5:8888`) — every request timed out —
while `ip addr` inside the namespace looked correct and a manually built namespace worked fine.
**Cause** Two overlapping problems:
1. A **stale host interface** (`selfgw…`) from an earlier interrupted run still carried a gateway
   address in the same `/30`.  With two interfaces holding the same address the host answered ARP on
   the wrong one, so packets left on the stale link and were dropped.  This is invisible in
   `ip addr` output for the *new* interface.
2. The proxy was listening on the wildcard address only.  Inside a workspace namespace every private
   range but its own gateway is blackholed, so traffic destined to `10.77.x.y` must be accepted **on
   that address**.  Binding a non-local address requires `net.ipv4.ip_nonlocal_bind=1`.
**Fix**
* `NetworkManager.destroy()` now releases *any* host interface configured inside the workspace's
  subnet and removes stray `veth0`/`selfgw*` leftovers before creating a new pair, so creation is
  self-healing.
* `EgressGateway` supports `SO_REUSEPORT` listeners per address (`add_bind`), and the workspace
  manager enables `ip_nonlocal_bind` and opens a listener on each workspace's gateway address.
* The payload environment is delivered through `/run/self-env`, owned by the sandbox uid (mode 0600),
  because `env -i` (used to guarantee no host variable leaks in) also clears it and the Landlock
  helper runs before the payload.
**Guard** `tests/integration/test_network_isolation.py` (allowlisted hosts reachable through the
gateway, everything else denied, gateway itself reachable, metadata/host services unreachable).

### Verified behaviour after N-11 (2026-12-13)

```
-- isolation --
  host sshd:22     blocked (EHOSTUNREACH)
  host rpcbind:111 blocked (EHOSTUNREACH)
  metadata         blocked (EHOSTUNREACH)
  public 1.1.1.1   blocked (timeout)
  gateway          REACHABLE
-- egress through gateway --
  https://pypi.org/simple/pyyaml/            OK 200
  https://registry.npmjs.org/left-pad        OK 200
  https://github.com                         OK 200
  https://example.com/                       DENIED 403 (not in allowlist)
  http://169.254.169.254/latest/meta-data/   DENIED 403 (denied network 169.254.0.0/16)
  http://10.0.0.1/                           DENIED 403 (denied network 10.0.0.0/8)
```

---

## N-12 — Browser automation: three bugs that only appeared under real use (2026-12-13)

Component 6 (isolated browser) is verified working. Getting there required fixing problems that no
amount of "did it install?" checking would have surfaced.

### N-12.1 Artifact archiving silently did nothing

**Symptom** `BrowserController.run()` returned `ok: true` and a screenshot path, but
`var/artifacts/screenshots/` stayed empty. No error, no warning.
**Cause** The browser reports paths *as the sandbox sees them* (`/workspace/artifacts/x.png`). The
control plane then called `shutil.copyfile()` on that path **on the host**, where it does not exist —
guarded by `if not path.exists(): return None`, which turned a bug into a silent no-op.
**Fix** `_host_path()` maps `/workspace/...` onto `var/workspaces/<id>/project/...`, and archiving now
falls back to the sandbox path only if the copy genuinely fails.
**Guard** Verified by re-running a capture and confirming a file appears under `var/artifacts/`.

### N-12.2 Chromium does not trust the provider's TLS interception

**Symptom** `https://github.com` failed with `net::ERR_CERT_AUTHORITY_INVALID` while `curl`,
`python` and `node` all reached the same URL successfully.
**Cause** Every TLS connection here terminates at the provider egress proxy, which re-signs with
`E2B Proxy CA`. That CA *is* in the merged bundle written into the sandbox
(`/etc/ssl/certs/ca-certificates.crt`, 433 919 bytes, 285 certs, includes E2B). But Chromium reads
neither `SSL_CERT_FILE` nor `NODE_EXTRA_CA_CERTS`, and its NSS trust store cannot be provisioned
because no apt mirror is reachable.
**Fix** An explicit, typed, logged opt-in: `browser.trust_intercepted_tls` (env
`SELF_BROWSER_TRUST_INTERCEPTED_TLS`), default **false**, producing a `browser.tls_relaxed` warning
event on every use. The relaxation applies only to the sandboxed browser process, which has no route
except the allowlisting gateway. It is not applied globally and does not touch curl/python/node.
**Rejected alternative** Setting `--ignore-certificate-errors` unconditionally. It would have "worked"
and hidden the fact that verification was off.

### N-12.3 What the provider blocks, and how it shows up

`github.githubassets.com`, `avatars.githubusercontent.com`, `raw.githubusercontent.com` and
`objects.githubusercontent.com` resolve and complete TCP, but their TLS handshake is reset:

```
$ curl -sS -o /dev/null -w '%{http_code}' https://github.githubassets.com/     -> 000
$ curl -sS -o /dev/null -w '%{http_code}' https://github.com/                  -> 200
```

This happens **outside SELF's gateway too**, so it is a provider-side limitation, not a policy bug.
Consequence: `github.com` loads and renders correctly but **unstyled**, because its CSS/fonts/images
live on those hosts. Recorded in `configs/egress-allowlist.toml` under "verified BLOCKED" so the next
person does not spend an afternoon debugging the allowlist.

### Verified behaviour after N-12 (2026-12-13)

```
browser.provisioned      true   (@sparticuz/chromium 131.0.1 + playwright-core 1.49.1 via npm)
data: page render        ok    341 ms
https://github.com       ok    921–1037 ms   (unstyled: CDN hosts blocked by provider)
https://pypi.org/...     ok    427–434 ms
artifact archiving       ok    var/artifacts/screenshots/ws-…-screenshot-….png (70 KB, 141 KB)
```

---

## N-13 — Monitoring: three bugs found by writing tests, not by writing code (2026-12-13)

Component 7 (monitoring) is implemented as `infrastructure/monitoring/` with **zero new dependencies**:
Prometheus text exposition, the OTel span data model and JSONL log aggregation are implemented
against their published formats rather than by vendoring an SDK. Rationale: egress here only reaches
PyPI/npm/GitHub, and a metrics endpoint must keep working when everything else is broken — which
argues for the smallest possible surface.

### N-13.1 The audit metric counted everything, forever

**Symptom** None. The metric looked perfect and returned plausible numbers.
**Cause** `collect_audit` used SQLite's `datetime('now', '-3600 seconds')`, which yields
`2026-12-13 22:00:00` (space separator). Stored timestamps are ISO-8601 with a `T`
(`2026-12-13T22:00:00.000Z`). Because `'T' (0x54) > ' ' (0x20)`, **every stored row sorted above the
cutoff**, so the "events in the last hour" gauge was really "events, ever". An alert built on it
could never fire and a dashboard would be quietly wrong.
**Fix** The cutoff is computed in Python and formatted identically to the stored values.
**Guard** `test_audit_metric_excludes_events_outside_the_window` inserts an event dated `2000-01-01`
and asserts the gauge is `0`.

### N-13.2 Metrics with no samples lost their TYPE line

**Cause** `Metric.render()` appended HELP and TYPE, then `lines.pop()` when there were no samples —
removing the **TYPE** line, not the HELP line.
**Consequence** Empty metric families were emitted as HELP-only, which is invalid exposition text and
breaks alerting rules that reference a metric before its first event.
**Fix** HELP and TYPE are always emitted; only samples are conditional.
**Guard** `test_metric_without_samples_still_declares_help_and_type`.

### N-13.3 Log aggregation assumed a directory layout that does not exist

**Cause** The aggregator looked for `var/logs/exec/*.log`. The executor actually writes
`var/logs/<workspace-id>/ex-<exec-id>.log`. The aggregator therefore found **0 streams** while
claiming success, and `summary()` reported `total_bytes: 0`.
**Fix** `sources()` now discovers top-level control-plane streams *and* per-workspace `ex-*.log`
files; `tail_exec()` and raw-output classification were updated to match.
**Guard** The `tmp_logs` fixture reproduces the real on-disk layout, and the aggregation tests fail if
the layout changes again.

### Also found: the control plane had never written a log file

`configure_logging()` existed with rotation and JSON formatting, but **nothing called it** — so
`var/logs/self.log` did not exist in any prior phase. `monitoring.bootstrap_observability(settings)`
now wires logging + spans from typed settings and is idempotent, so the API server and CLI can both
call it without duplicating handlers. Verified by writing an event and reading it back through the
aggregator.

### Verified behaviour after N-13 (2026-12-13)

```
/metrics               200, 48 lines, 15 live cgroup series (memory.current/peak, cpu.stat)
/-/healthy             200 "ok"
/healthz               200 — 6/6 checks ok
  database   ok 1 workspace(s)
  disk       ok min free 18 165 MiB
  cgroups    ok cpuset,cpu,io,memory,hugetlb,pids
  gateway    ok listening on 10.77.0.5:8888
  profiles   ok 13 profile(s)
  browser    ok provisioned
tracing                4 spans, correct parent/child nesting, W3C 32/16-hex ids
log aggregation        147 streams discovered, newest-first search, level/workspace/event filters
test suite             26 passed (0.7 s, no root, no network)
```

### Deliberate limitations (stated, not hidden)

* Metrics are **recomputed from SQLite on each scrape** rather than kept in process memory. A gauge in
  RAM resets on restart and lies after a crash; recomputing costs a few milliseconds and stays true.
* No OTLP/gRPC exporter and no sampling: spans are local JSONL. `SpanExporter` is the seam where a
  real collector would be plugged in without touching call sites.
* `/metrics` is unauthenticated by design (a scraper holds no SELF token) and exposes only values
  derivable from state already visible to the operator — no command output, environment or tokens.

---

## N-14 — The unified API, and what testing it exposed (2026-12-13)

`infrastructure/api/server.py` (stdlib-only router + server), `infrastructure/api/cli.py` (`self`), and
`infrastructure/api/__init__.py` (`build_api` wiring in dependency order). Verified end-to-end over real
HTTP against a real namespace workspace: create → exec → timeout → snapshot → browser → logs → health.

### N-14.1 Logging was able to crash the operation it described

**Symptom** `POST /v1/workspaces` returned a generic 500. Traceback in `var/logs/self.log`:
`KeyError: "Attempt to overwrite 'name' in LogRecord"`.
**Cause** `manager.create()` logs `name=workspace.name`. `logging.LogRecord` already has a `name`
attribute, and `Logger.makeRecord` raises on collision. The call had been there since the first
commit — it only became reachable once logging was actually configured (§ N-13).
**Fix** `log_event()` now namespaces any reserved attribute as `field_<name>` instead of raising.
A logging call must never be able to take down the operation it is describing; that is precisely the
class of bug that survives to production because it only fires on the happy path.
**Guard** `log_event(..., name=..., msg=...)` verified to emit `field_name` / `field_msg`.

### N-14.2 `vars()` on a slotted dataclass

**Symptom** `GET /v1/config` → 500, `TypeError: vars() argument must have __dict__ attribute`.
**Cause** `Settings.to_dict()` used `vars(self.paths)`, but every config section is
`@dataclass(slots=True)`, which has no `__dict__`. Nothing had ever called `to_dict()`.
**Fix** `Settings._fields()` uses `dataclasses.fields()`; works for slotted and dict-backed classes.

### N-14.3 `argparse.REMAINDER` silently swallowed `exec` flags

**Symptom** `self exec ws --timeout 2 -- sleep 20` failed with `FileNotFoundError: '--timeout'` — the
flag was being forwarded as the program name.
**Cause** `argv` was declared `nargs=argparse.REMAINDER`, which captures everything after the first
positional, including SELF's own flags.
**Fix** `main()` splits the raw argv at the first bare `--`: SELF's flags before, the command verbatim
after. Verified for `--timeout 2 -- sleep 20`, `-- head -5 file`, and `--cwd /tmp --no-network -- ls -la`.

### N-14.4 `ResourceExhaustedError` mapped to 500

**Symptom** Hitting `limits.max_concurrent` returned `500 internal_error`.
**Cause** `_classify()` did not know the class, so it fell through to the 500 default.
**Fix** Every `SelfError` subclass is now mapped, and a test asserts the mapping is **complete** by
enumerating `infrastructure.core.errors` — a new error class fails the suite instead of quietly
becoming a 500.

### N-14.5 A 50 MB HTML page is a real limit, not a bug

`https://pypi.org/simple/` returns **49 865 826 bytes** of HTML (measured with `curl` inside the
workspace: `49865826 bytes, 0.36s`). Chromium dies while loading it, before any capture runs — both
`screenshot` and `html` modes fail with "Target page, context or browser has been closed".

This is **not** a cgroup OOM: `memory.peak` for the workspace cgroup stayed at 2.4 MB and
`memory.events` shows `oom_kill 0`, which also proves Chromium allocates outside the workspace cgroup
(it is the control plane that forks it). It is the renderer exhausting itself on a 30 000-link
document.

Consequence, stated rather than hidden: **very large single-page documents cannot be captured at the
default 768 MiB workspace limit.** Practically, capture a narrower URL
(`/simple/pyyaml/` works: `/simple/pyyaml/` and `https://github.com` both return `ok: true` in
0.3–2.6 s). The driver now reports this as a structured error naming the cause instead of throwing away
the diagnostics it had already collected.

### Verified behaviour after N-14 (2026-12-13)

```
self version                200  {"api":"v1","backend":"namespace","python":"3.11.2"}
self health                 200  6/6 ok (database, disk, cgroups, gateway, profiles, browser)
self workspaces create      201  ws-rqn33afw5fye profile=python state=ready
self exec ... -- python3    0    "hello from sandbox" / cwd=/workspace
self exec ... -- sh -c exit 7    exit code propagated as 7
self exec --timeout 2       1    "self: TimeoutError: timed out"
self browser https://github.com 200 ok, 2.6 s
self snapshot create        201  sn-rqn6e36tfryv (623 bytes)
self logs --limit 3         200  newest-first across streams
/metrics                    200  16 series
auth: no/wrong token 401, correct 200, health+version public
insecure bind refused: ApiError insecure_bind (non-loopback without a token)
test suite                  51 passed
```

### Deliberate API limitations

* **No streaming exec.** The docstring promises `application/x-ndjson` line streaming; it is not
  implemented, so the promise was removed from behaviour and noted here rather than left implied.
* **No pagination** on `/v1/logs` beyond `limit`; aggregates are bounded by `MAX_SCAN_BYTES`.
* **No RBAC.** One bearer token, all-or-nothing. Multi-tenant authorisation is future work.
* `build_api()` sets `manager._proxy_url_for` directly. It is private-access wiring across a module
  boundary — real debt, recorded rather than hidden.

---

## N-15 — CRITICAL: resource limits were never enforced (2026-12-13)

This is the most consequential defect found in the whole build, and it was invisible from every angle
except actually allocating memory inside a workspace. **Every earlier claim that "cgroup limits are
enforced" was wrong.**

### Symptom

A workspace created with `--memory-mb 256` happily allocated **400 MB**:

```
workspace: ws-… memory_mb=256
memory.max: 268435456            # the limit WAS configured
inside: cgroup: 0::/user         # …but the payload was not in that cgroup
alloc test: ALLOCATED 400MB - limit NOT enforced
peak: 0                          # the workspace cgroup had never held a process
```

### Cause — two independent bugs stacked

**1. The wrong process was attached.** The control plane spawned
`sudo unshare --pid --fork …` and then wrote `proc.pid` to `cgroup.procs`. With `--fork`, the entry
script becomes PID 1 of a *new PID namespace* while `proc.pid` is the `sudo`/`unshare` wrapper. Writing
the wrapper's pid **succeeded**, the wrapper exited immediately, and the payload — the only process that
mattered — stayed in the default cgroup. The attach was guarded by `except SandboxError: log.warning`,
so a silent success on the wrong pid looked identical to success.

**2. The cgroup was not reachable from inside the sandbox.** Even attaching the right pid needs a path.
The sandbox mounts a synthetic `/proc`, `/tmp`, `/run` and a few read-only system trees — **`/sys` is
never mounted**, by design, so the payload cannot read host hardware or device information. The entry
script therefore could not see `/sys/fs/cgroup` at all. The first fix attempt failed exactly here, and
the failure was only visible because the script was made to *report* it:
`SELF-WARNING: could not join cgroup; resource limits will NOT apply`.

### Fix

* The entry script writes **its own `$$`** to `cgroup.procs`. It runs as root before `setpriv` drops
  privileges, inside the PID namespace, so `$$` is the process that actually becomes the payload.
* The runner publishes **only that workspace's cgroup directory** (`self-<id>`) as a bind mount at
  `<root>/self-cgroup`, read-write, after `cg.create()` and before spawning. `/sys` stays unmounted, so
  the payload sees one kernel-created leaf and nothing above it — no sibling workspace's cgroup, no host
  devices.
* `shift 11` → `shift 12` in the entry script: adding the cgroup argument left the script shifting one
  short, so every payload received the cgroup path as its command name
  (`FileNotFoundError: '/sys/fs/cgroup/…'`). The Landlock helper's traceback is what pointed at it.
* Failure to bind is now a logged `cgroup.bind_failed` warning naming the consequence — *"resource
  limits will NOT be enforced"* — instead of a silent no-op.

### Verification after the fix

```
cgroup dir arg: /sys/fs/cgroup/self-ws-rr0k2nvwmajc   exists on host: True
inside:         0::/self-ws-rr0k2nvwmajc               # the payload is in its own cgroup
host mount:     cgroup2 on …/root/self-cgroup type cgroup2 (rw,…)
100MB -> exit=0    oom=False   "ok 100MB"
400MB -> killed    oom=True    (memory.events: oom_kill 4, max 70)
memory.peak:    268435456                              # hit the 256 MiB limit exactly
```

### Why this matters

The whole isolation story rests on the cgroup. A workspace that can allocate unbounded memory on a
3.85 GiB host with **no swap** does not just fail to isolate — it takes the control plane down with it,
which is a denial of service an agent can trigger by accident. Every "verified" line about resource
limits in earlier reports has been corrected in `reports/progress.md`.

**Lesson recorded for the next phase:** "the limit is configured" and "the limit is enforced" are
different claims, and only allocating past the limit distinguishes them. Configuration was never the
hard part.

---

## N-16. Every removed workspace leaked its cgroup — and the log called it "deferred"

**Found by:** reading the production JSONL log after an ordinary workspace deletion, and noticing
`cgroup.destroy_deferred … rmdir: Device or resource busy` on a workspace that had done nothing unusual.

**Symptom.** Each removed workspace left `/sys/fs/cgroup/self-ws-<id>` behind permanently. The log line
was a WARNING, not an error, and its wording ("removal deferred") implied the kernel would finish the
job later. It never does. `scripts/recovery/recover.sh` had debris to clean after *normal use*, which is
how the leak was confirmed: debris should appear after a crash, not after `self workspaces rm`.

**Cause.** The runner bind-mounts the workspace's cgroup leaf into the sandbox root at
`root/self-cgroup` so a payload can add itself to its own cgroup (N-15). **A cgroup that is still
bind-mounted cannot be removed** — `rmdir` returns `EBUSY`. `remove()` called `cgroups.destroy()`
*before* `rtree(layout.base)`, and `teardown()` (the only thing that unmounts the rootfs, via
`_unmount_all`) ran later or not at all. So the mount always outlived the attempted removal.

**Fix.** Release the mounts under the workspace root *before* destroying the cgroup, in both `stop()`
and `remove()`, via a new `_release_cgroup_mount()`. It reads `/proc/mounts`, filters to paths under the
root, and unmounts deepest-first with `umount -l` (lazy, so a busy mount still detaches). When
`keep_stopped_rootfs` is true, `stop()` releases only the mount and keeps the rootfs.

**Verification.** Three create → 3×execute → remove cycles, checking `/sys/fs/cgroup` immediately after
each removal:

```
cycle 0: cgroup removed=True
cycle 1: cgroup removed=True
cycle 2: cgroup removed=True
LEFTOVERS: none
```

Before the fix the same script printed `cgroup after remove: True` and logged `cgroup removal deferred`.

### The part worth recording: I fixed the wrong thing first

My first hypothesis was that `cgroup.kill` reaps asynchronously, so `rmdir` raced the kernel. I added a
`_wait_for_empty()` poll and an integration test — and the whole suite **passed with the fix removed**,
which is the only reason I kept looking. I then measured the hypothesis directly:

```
sudo -n sh -c 'echo 1 > …/cgroup.kill; cat …/cgroup.procs; rmdir …'
procs right after kill: []      # already empty
rmdir rc=0
```

`cgroup.kill` reaps synchronously on this kernel. The hypothesis was wrong, the added code was dead
weight, and the test could not distinguish fixed from broken. Both were reverted.

Two lessons, both about method rather than code:

1. **A test that passes with the bug present is worse than no test**, because it certifies the bug. I
   only trusted the final test after watching it fail against the reverted ordering with the exact
   `cgroup removal deferred` warning in the captured log.
2. **A plausible mechanism is not a diagnosis.** The first hypothesis was internally consistent and
   completely wrong. The measurement that settled it took one command.

**Also corrected:** the warning text. "removal deferred" describes an intention the kernel does not
have. It now logs `cgroup.destroy_deferred` with whatever `rmdir` said, and the recovery script is the
documented remedy — rather than the phrasing implying the situation is self-healing.
