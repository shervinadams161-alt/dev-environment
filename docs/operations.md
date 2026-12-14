# SELF operations guide

Everything here was executed on this host. Where something needs privileges, it says so and says what
happens without them.

---

## 0. Before anything: can this host run SELF?

```sh
scripts/bootstrap.sh          # human-readable
scripts/bootstrap.sh --json   # machine-readable
```

This is **read-only** and installs nothing. It answers whose problem a failure is: the host's or the
code's. Exit code 0 means every required capability is present.

It checks, in this order:

| Check | Why it can fail | Consequence if absent |
|---|---|---|
| cgroup v2 unified | `/sys/fs/cgroup/cgroup.controllers` missing | **no resource limits at all** |
| mount/pid/net/uts/ipc namespaces | `unshare` blocked, or a nesting limit | workspaces share the host view |
| `unshare`, `ip` binaries | minimal images | sandbox cannot be constructed |
| Landlock in the LSM list | kernel < 5.13 or LSM disabled | filesystem rules skipped (namespaces still apply) |
| passwordless `sudo -n` | interactive sudo | workspace creation fails; nothing degrades silently |
| python ≥ 3.11 | older distro | `tomllib` missing, config will not parse |

It also reports, as **information rather than requirements**, which container/microVM runtimes exist
(`docker`, `podman`, `runsc`, `firecracker`, `/dev/kvm`). On the reference host all five are absent,
which is precisely why namespace isolation is the implemented backend — see `README.md`
"Interpreting that in the current environment".

**No swap is a warning, not a failure** — but it changes behaviour: a runaway workspace is OOM-killed
rather than paged, which is why `limits.max_concurrent` defaults to 1.

---

## 1. Start, stop, verify

```sh
scripts/install.sh --check      # verify prerequisites, change nothing
scripts/install.sh --dev        # create .venv, install test requirements
scripts/install.sh --browser    # provision Chromium (~256 MB, needs npm)

.venv/bin/self serve            # API 8420, metrics 9464, egress gateway 8888
.venv/bin/self doctor           # one-shot health report, in-process
scripts/run-tests.sh            # unit tests (no root, no network)
scripts/run-tests.sh --all      # + privileged integration tests (needs sudo)
```

`self serve` prints the three endpoints and blocks until ctrl-c. It stops the gateway and metrics
endpoints on the way out.

**Ports**

| Port | Service | Bound to | Auth |
|---|---|---|---|
| 8420 | API | `api.bind`, default `127.0.0.1` | bearer token (required off-loopback) |
| 9464 | metrics | `0.0.0.0` | **none by design** |
| 8888 | egress gateway | `0.0.0.0` + one listener per workspace | allowlist enforced in code |
| 5353 | DNS stub | reserved | — |

`SELF_METRICS_BIND=127.0.0.1` to keep metrics host-local.

### Running the browser preview

The committed config binds loopback (`api.bind = "127.0.0.1"`), which is the safe default and is
enforced: **a non-loopback bind without a token is refused at config load**, not at first request.

The platform preview proxy reaches the sandbox from outside, so the API must listen on `0.0.0.0`.
Both conditions therefore have to be satisfied together — public bind *and* a token:

```sh
# generate a token once, keep it out of git (var/ is gitignored)
openssl rand -hex 24 > var/run/preview.token

SELF_API_TOKEN="$(cat var/run/preview.token)" \
SELF_API_BIND=0.0.0.0 \
  .venv/bin/python -m infrastructure.api.cli serve --port 8420 --metrics-port 9464
```

Then drive it with the CLI:

```sh
self workspaces list --token "$(cat var/run/preview.token)"
# --token is accepted before or after the subcommand; SELF_API_TOKEN also works
```

**`GET /` now returns a small HTML landing page** listing the version, uptime, backend, whether auth is
enabled, and every registered endpoint. Before this it returned `{"error":{"code":"not_found"}}` for
`GET /`, so opening the preview looked like the service was down when it was healthy. The page is
public on purpose: a landing page behind authentication cannot tell you how to authenticate.

Do not put a token in `configs/self.toml` — that file is committed. Use `SELF_API_TOKEN`.

---

## 2. Configuration

One typed tree, loaded once at startup from `configs/self.toml`, overridden by `SELF_*`. No module
outside `infrastructure/core/config.py` reads the environment.

| Env | Config key | Notes |
|---|---|---|
| `SELF_CONFIG` | — | alternate TOML path |
| `SELF_API_BIND` / `SELF_API_PORT` | `api.bind` / `api.port` | |
| `SELF_API_TOKEN` | `api.token` | required for non-loopback binds |
| `SELF_MEMORY_MB` / `SELF_CPU_QUOTA` / `SELF_PIDS_MAX` | `limits.*` | default workspace envelope |
| `SELF_MAX_CONCURRENT` | `limits.max_concurrent` | default **1**; raise only with memory headroom |
| `SELF_EXEC_TIMEOUT_S` | `limits.exec_timeout_s` | default 120 |
| `SELF_NETWORK_ENABLED` | `network.enabled` | |
| `SELF_ALLOW_ALL_EGRESS` | `network.allow_all` | **do not use**; bypasses the allowlist |
| `SELF_BROWSER_TRUST_INTERCEPTED_TLS` | `browser.trust_intercepted_tls` | see §6 |
| `SELF_LOG_LEVEL` / `SELF_LOG_JSON` | `observability.*` | |

After editing `configs/self.toml`, restart. There is no hot reload, by design — a config change that
silently takes effect mid-request is a good way to have two different limits in flight.

---

## 3. Resource limits — read this first

**Limits are enforced by cgroup v2, and getting there required a fix (§ N-15).** A workspace that is
configured with 256 MiB but *not actually in its cgroup* will happily allocate 400 MB. Verify, do not
assume:

```sh
self workspaces create probe --profile base --memory-mb 256
self exec ws-… -- cat /proc/self/cgroup
# must contain self-ws-…     NOT  0::/user
sudo cat /sys/fs/cgroup/self-ws-….memory.peak   # should rise as the workspace works
sudo cat /sys/fs/cgroup/self-ws-….memory.events # oom_kill > 0 once a limit is hit
```

If `/proc/self/cgroup` shows `0::/user`, **the sandbox is unbounded** and you have regressed N-15. The
execution log will also carry `SELF-WARNING: could not join cgroup` on stderr.

Sizing on this host: 2 vCPU, 3.85 GiB RAM, **no swap**. Defaults are deliberately conservative
(`memory_mb=768`, `max_concurrent=1`). Two 1.5 GiB workspaces plus the control plane will OOM the host,
and with no swap the OOM killer will pick something important. Raise `max_concurrent` only after
lowering per-workspace memory.

---

## 4. Egress control

The sandbox has no route except one `/32` gateway (`10.77.x.y`) that is SELF's own proxy. Private,
loopback, link-local and CGNAT ranges are denied **in code**, so adding `169.254.169.254` to the
allowlist cannot open it.

```sh
self exec ws-… -- curl -sS -o /dev/null -w '%{http_code}\n' https://pypi.org/simple/pyyaml/
self exec ws-… -- curl -sS -o /dev/null -w '%{http_code}\n' https://example.com/     # 403
self exec ws-… -- curl -sS -m 5 http://169.254.169.254/latest/meta-data/             # 403
```

Denials are audited as `egress.denied` with the reason (`not in allowlist`, `denied network
169.254.0.0/16`). Search them with `self logs --query egress`.

### When egress breaks

The most likely cause is **not** the allowlist. In order of likelihood, all observed here:

1. **A stale `selfgw*` interface owns the gateway address.** Two interfaces with the same address make
   ARP answer on the wrong link; `ip addr` looks perfectly fine. Fix:
   `for i in $(ip -o link show | grep -o 'selfgw[a-z0-9]*'); do sudo ip link del $i; done`
2. **`ip_nonlocal_bind` is 0**, so the per-workspace listener cannot bind `10.77.x.y`.
3. **The gateway process died** — `self health` reports `egress_gateway: failing`.

### What the provider blocks (not SELF's policy)

`github.githubassets.com`, `avatars.githubusercontent.com`, `raw.githubusercontent.com` and
`objects.githubusercontent.com` resolve and connect but their TLS handshake is reset by the egress
provider — from outside SELF's gateway too. Consequence: `github.com` renders **unstyled**. This is
recorded in `configs/egress-allowlist.toml` under "verified BLOCKED" so nobody spends an afternoon on it.

---

## 5. Workspaces

```sh
self workspaces create demo --profile python --memory-mb 512
self exec ws-… -- python3 -m pytest -q
self exec ws-… --timeout 30 -- sh -c 'make && make test'
self snapshot create ws-… --note 'before refactor'
self workspaces rm ws-… --keep-files        # keep the project tree
```

`stop` keeps the root filesystem and can be restarted. `rm` tears down the cgroup, the netns and the
project unless `--keep-files`. Removed workspaces stay in the database as `removed` so history and audit
records survive.

State lives in `var/state/self.db` (SQLite, WAL). Back up with `sqlite3 var/state/self.db '.backup …'`;
copying the file under load without `.backup` can capture a torn write.

---

## 6. Browser

Provisioned on first use from npm (~256 MB into `var/images/browser`), staged per workspace into
`.self/browser`.

```sh
self browser --workspace ws-… https://example.com
self browser --workspace ws-… --mode html https://example.com
self browser --workspace ws-… --full-page https://example.com
```

Screenshots are archived to `var/artifacts/screenshots/` and audited as `browser.artifact`.

**TLS.** Every connection here terminates at the provider proxy, which re-signs with `E2B Proxy CA`. That
CA is in the merged bundle and `curl`/`python`/`node` verify against it normally. Chromium does not read
`SSL_CERT_FILE` or `NODE_EXTRA_CA_CERTS`, and its NSS store cannot be provisioned without apt. Hence
`browser.trust_intercepted_tls` (default **false**, set to `true` in `configs/self.toml` here), which
relaxes verification **for the sandboxed browser process only** and logs `browser.tls_relaxed` on every
use. Turn it off anywhere TLS is not intercepted.

**Large pages fail, and that is measured, not suspected.** `https://pypi.org/simple/` returns 49.8 MB of
HTML and kills the renderer before any capture runs. `memory.events` shows `oom_kill 0`, so this is
renderer exhaustion, not the cgroup. Capture a narrower URL or raise `memory_mb`.

---

## 7. Monitoring

```sh
curl -s localhost:9464/metrics | grep '^self_'
curl -s localhost:9464/-/healthy
curl -s localhost:8420/v1/health | jq .status
self logs --level ERROR --limit 50
self logs --workspace ws-… --raw | head
```

**Three log streams, one query surface**

| Stream | Path | Answers |
|---|---|---|
| control plane | `var/logs/self.log` (JSONL, rotated) | what SELF did |
| per-execution | `var/logs/<ws>/ex-<id>.log` | what the command printed |
| traces | `var/logs/spans.jsonl` | how long each step took |

`self logs` searches all of them newest-first. `--raw` includes command output.

Prometheus and Grafana are **not running** — no apt, no container runtime. The exposition format is
correct and scrapeable; a collector is absent. Same for OTel: spans are local JSONL, and `SpanExporter`
is the seam where a real exporter plugs in.

---

## 8. Failure recovery

`scripts/recovery/recover.sh` is the entry point. It **diagnoses five categories of debris in order**,
shows you what it found, and only then repairs (unless `--dry-run`).

```sh
scripts/recovery/recover.sh --dry-run   # diagnose, change nothing
scripts/recovery/recover.sh             # diagnose, confirm, repair
scripts/recovery/recover.sh --yes       # unattended
```

Verified on this host: it found four leftover `self-ws-*` cgroups from a crashed test run, reported
"1 category of debris found", removed all four on repair, and re-ran clean.

### Why five categories and this order

1. **Mounts under `var/workspaces/*/root`.** A dead sandbox leaves bind mounts behind, which hold the
   tree busy and make every later step fail with `EBUSY`. Unmounted first, deepest path first.
2. **Network namespaces and veth pairs.** Deleted *after* mounts but *before* cgroups. The dangerous
   case: a stale `selfgw*` still holding the gateway address answers ARP for it, so every workspace's
   traffic goes to a dead link and times out — while `ip addr` looks perfectly correct. This is the
   single most confusing failure mode in the project (§4.1).
3. **Empty workspace cgroups.** A cgroup with live processes is left alone and reported.
4. **State vs reality.** A workspace recorded as `ready` whose rootfs no longer exists on disk. The
   script reports it; it does not delete the record, because only you know whether the project tree
   mattered.
5. **Runtime directories.** Missing ones are recreated.

The script **never touches `var/workspaces/*/project`** — that is your code, not debris.

### After a reboot

```sh
scripts/recovery/recover.sh
scripts/bootstrap.sh          # confirm the host still offers the required capabilities
.venv/bin/self doctor         # confirm every subsystem before creating workspaces
```

Workspace rows survive in SQLite; `start` recreates the cgroup and netns on demand.

### Common errors

**`ConflictError: a workspace with that name already exists`** — the name is taken, including by a
`removed` record (names stay reserved so audit history remains resolvable). Use a new name, or
`self workspaces rm` the old one first.

**`ResourceExhaustedError: maximum of N active workspace(s)`** (HTTP 429) — a stale workspace holds a
slot. `self workspaces list` shows it. Remove it, or raise `limits.max_concurrent` **only** if the host
has the memory: the reference host has 3.8 GiB and no swap, so 1 is the honest default and 2 is the
practical ceiling.

**Everything times out through the gateway** — §4.1. Look for a stale `selfgw*` interface *before*
touching the allowlist. Two interfaces holding the same gateway address silently break egress for
everything.

**`memory_peak` is 0 in `/v1/workspaces/{id}/usage`** — either the workspace has not executed since its
cgroup was created, or its payload escaped the cgroup. See `reports/implementation-notes.md` N-15;
this exact symptom was a real bug where limits were configured and never applied.

**`cgroup removal deferred` in the log** — a workspace cgroup could not be removed because something
still held it mounted (`rmdir: Device or resource busy`). This was a real leak (§ N-16): every removed
workspace left a stale `self-ws-*` directory, and the message's wording made it look self-healing. It is
fixed, so seeing it now means either an older workspace predates the fix, or a process survived
`cgroup.kill`. Both are handled by `scripts/recovery/recover.sh`, which removes empty workspace cgroups
and reports any that still have processes.

**Disk full** — `var/images/browser` is ~256 MB and snapshots accumulate. Check with
`self workspaces list`, `sqlite3 var/state/self.db 'select count(*) from snapshots'`, and
`du -sh var/*`.

---

## 9. Privileges

Two operations need root, both via `sudo -n` (never running SELF itself as root):

1. **Creating cgroups** under `/sys/fs/cgroup` (the unified root is not writable by an unprivileged user).
2. **Creating veth pairs and network namespaces**, and setting `net.ipv4.ip_nonlocal_bind=1`.

Without sudo, workspace creation fails with a documented error rather than degrading silently. The
sandboxed payload always runs as an unprivileged uid (default 1000) with `NoNewPrivs: 1`.

SELF does not modify firewall rules, does not disable any protection to "make networking work", and the
only sysctl it touches is `ip_nonlocal_bind` (and `arp_ignore` was found to break the veth pair and
reverted — see `reports/implementation-notes.md`).

---

## 10. Known limitations, so nobody is surprised

1. **Namespace isolation, not a VM.** No `/dev/kvm`, no container runtime, no apt → no
   Firecracker/gVisor. A kernel bug is an escape. See `reports/security-audit.md`.
2. **No external databases.** SQLite only; PostgreSQL/Redis/Qdrant/MinIO are not running.
3. **2 vCPU / 3.85 GiB / no swap.** Concurrency is real but small.
4. **Chromium shares the sandbox trust domain** — a hostile page runs with the code's privileges.
5. **Metrics and traces have formats but no collectors.**
6. **Very large pages cannot be screenshotted** (§6).
7. **No RBAC** — one token, all-or-nothing.
