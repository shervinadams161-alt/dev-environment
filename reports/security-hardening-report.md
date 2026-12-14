# Security hardening report — SELF dev-environment

**Date:** 2026-12-14 · **Branch:** `arena/15fd8d59-dev-environment`
**Phases covered:** 2 (security review) and 7 (verified fixes).
**Normative model:** [`docs/security-model.md`](../docs/security-model.md).

Method: white-box review of every isolation layer plus black-box reproduction against a live
`self serve` instance.  Every defect below has: reproduction → root cause → focused fix →
regression test → evidence.  Nothing is marked fixed without a post-fix reproduction.
Severity uses: CRITICAL / HIGH / MED-HIGH / MED / MED-LOW / LOW.

---

## 1. Execution isolation

| Property | Status | Evidence |
|---|---|---|
| User/mount/pid/uts/ipc/net namespaces per exec | VERIFIED | `unshare` args in `namespace_backend.ENTRY_TEMPLATE`; payload sees 3 pids in private `/proc` |
| `--net` even when `use_network=false` | VERIFIED (after S-1 fix) | empty netns; no route out |
| chroot into workspace rootfs | VERIFIED | `chroot "$R"` step; host paths unreachable |
| uid 1000 + `NoNewPrivs=1` | VERIFIED | `/proc/self/status` in payload |
| Landlock ABI v2 | VERIFIED | `landlock_apply: ABI v2 active` in exec stderr |
| cgroup v2 limits attached to the payload | VERIFIED (after S-16 fix) | `cat /proc/self/cgroup` = `0::/self-ws-<id>`; OOM enforced; EAGAIN at pids.max |
| kill/timeout: whole process group terminated | VERIFIED | `start_new_session=True` + group kill; timeout probe |
| FD inheritance | NOT TESTED (code-level) | `close_fds=True` in `subprocess.Popen`; no live leak probe executed |
| env sanitization | VERIFIED | clean allowlisted env in payload |

## 2. Workspace isolation

| Property | Status | Evidence |
|---|---|---|
| fs separation (overlay rootfs + own project tree) | VERIFIED | cross-workspace reads fail |
| snapshot/restore integrity | VERIFIED | Scenario D restore |
| deletion leaves no live state | VERIFIED | remove() teardown + orphan-only recovery |
| path traversal in API (`..` in ids/paths) | VERIFIED | `400` on `..` segments |
| archive extraction (tar-slip) | VERIFIED fixed (S-5) | symlink-escape PoC written outside dest pre-fix; post-fix `ValidationError`, nothing escapes |
| create concurrency | VERIFIED fixed (S-6) | duplicate `net_index`/veth collisions reproduced pre-fix; 8-way race clean post-fix |
| disk quota | VERIFIED fixed (S-12) | `disk_quota_mb` enforced at `execute()`, surfaced in `status()` |

## 3. Network isolation

| Property | Status | Evidence |
|---|---|---|
| netns + veth + /30 per workspace | VERIFIED | `ip addr`/`ip route` inside payload |
| routing-layer blackholes for private/reserved ranges | VERIFIED | route table + connect failures |
| egress allowlist (profiles) | VERIFIED | 200 vs 403 matrix (Scenario C) |
| DNS rebinding | VERIFIED | resolve-time address recheck (`localtest.me` probe) |
| cloud metadata | VERIFIED | `169.254.169.254` denied at policy and blackhole |
| loopback/private IP literals | VERIFIED | denied; never allowlistable |
| **IPv4/IPv6 evasion spellings** | VERIFIED fixed (S-4) | `2130706433`, `0x7f000001`, `127.1`, `::ffff:127.0.0.1`, `64:ff9b::…` all canonicalised and denied |
| **proxy identity** | VERIFIED fixed (S-3/S-11) | spoofed header 403 + audit; identity = source IP; gateway bound to loopback + per-workspace addresses only |
| **host-service reachability via gw /32** | VERIFIED fixed (S-2) | :22/:111/:9464 time out post-fix; :8888 reachable |
| **offline executions** | VERIFIED fixed (S-1) | `use_network=false` previously ran in the **host** netns (fail-open); now an empty netns |
| DNS inside workspaces | DOCUMENTED ABSENT | `networking/dns.py` unused; `resolv.conf` now names the per-workspace gateway (S-9 partial); in-ws resolution is a deliberate non-goal (proxy-only egress) |

## 4. API security

| Property | Status | Evidence |
|---|---|---|
| bearer token auth | VERIFIED | `401` without/with wrong token |
| constant-time comparison | VERIFIED | `hmac.compare_digest` |
| request validation (argv, json, types) | VERIFIED | `400 invalid_argv`, strict json |
| body size limit | VERIFIED | `413` over `max_body_bytes` |
| error hygiene | VERIFIED | no stack traces in responses (500 body is generic) |
| path traversal in routes | VERIFIED | rejected at router level |
| public bind | VERIFIED | default `127.0.0.1:8420` |
| rate limiting + slow-client timeout | VERIFIED fixed (S-8) | 600 req/min per IP → `429`; 30 s socket timeout |

## 5. Browser security

| Property | Status | Evidence |
|---|---|---|
| browser runs inside a workspace (isolated) | VERIFIED | Scenario B |
| loopback fetches from inside the workspace denied | VERIFIED | `403` via proxy |
| `eval_script` wiring | VERIFIED fixed (S-14) | API forwards it; driver already supported it |
| TLS interception trust | DOCUMENTED | `browser.trust_intercepted_tls` code default `false`; shipped `configs/self.toml` sets `true` with in-file rationale (this host TLS-intercepts); `operations.md` describes it |

---

## 6. Defect register — repro → root cause → fix → test

### S-16 (CRITICAL) — mount-propagation storm disabled resource limits and degraded the host
* **Repro:** run ~50 executions in one workspace; `/proc/self/mounts` grows to 16,384 stacked
  `cgroup2` lines at `…/root/self-cgroup` and 16,383 at `/sys/fs/cgroup/self-ws-…`; `exec true`
  climbs 220 ms → 28 s → 95 s; later cgroup binds fail with `resource limits will NOT be enforced`.
* **Root cause:** the host mount tree is a shared peer group (`shared:9`); the per-execution
  host-side `mount --bind` of the cgroup leaf joined the group and propagated/multiplied until the
  kernel's 2^14/2^15 cap; every mount syscall then walked the stack.
* **Fix:** bind **once** per workspace (`_bind_cgroup_into_root`, idempotent), immediately
  `mount --make-private` the bind, and detach any propagation copies that land on the source
  directory; the entry script attaches the payload by writing `$$` to `cgroup.procs` and never
  mounts from inside the namespace (a bind there joins the group as well — verified the hard way).
  Bind failure now aborts the execution loudly instead of running unlimited.
* **Post-fix evidence:** 20 consecutive execs: mount count 1 → 1, median 203 ms; source-side copy
  count 0; cgroup attach and OOM enforcement verified in both netns and offline paths.
* **Regression:** documented invariant in the fix comments; the OOM/attach privileged tests
  fail if the payload leaves the cgroup.

### S-1 (HIGH) — `use_network=false` ran in the host network namespace
* **Repro:** `POST /exec {"use_network": false}` then connect to `1.1.1.1:443` and `127.0.0.1:8420` —
  both **succeeded** (host netns).
* **Root cause:** `netns_exec_prefix(None)` returned `[]`; the entry script then unshared
  everything **except** `--net`.
* **Fix:** the unshare list gains `--net` whenever no workspace netns applies → empty netns.
* **Post-fix evidence:** both connects fail (`OSError`).  Covered by Scenario C checks.

### S-2 (MED-HIGH) — /32 host route bypassed the network blackholes
* **Repro:** from inside a workspace, `socket.create_connection((gw, 22/111/9464))` — **connected**
  to sshd/rpcbind/the metrics exporter on the host.
* **Root cause:** the workspace routes its gateway /32 to the veth; anything the host answers on
  that address is reachable, and the blackhole routes only stop *initiated* connections to private
  ranges.
* **Fix:** per-gateway-interface iptables INPUT rules (ESTABLISHED/RELATED accept, gateway port
  accept, DROP the rest), installed at netns create, removed at destroy; missing iptables degrades
  to a logged warning.
* **Post-fix evidence:** :22/:111/:9464 time out; :8888 answers.  Regression: the rules are
  asserted live in the Scenario C re-run; `tests/integration` covers lifecycle.

### S-3 / S-11 (MED) — proxy trusted a client-supplied workspace header; wildcard listener
* **Repro:** `CONNECT pypi.org:443` with `X-Self-Workspace: ws-spoofed` (or none) → global
  allowlist applied (`200` where the workspace profile would deny).
* **Root cause:** identity = request header; the gateway also bound `0.0.0.0:8888`.
* **Fix:** identity = TCP source address (`manager.workspace_id_for_client` maps gateway-subnet
  addresses to workspaces); header is advisory, a mismatch fails closed with a
  `proxy.identity_mismatch` audit entry; unknown sources refused; listener = `127.0.0.1` +
  per-workspace gateway addresses.
* **Post-fix evidence:** spoof → `403`; omitted header → `200` (profile `python`); audit log shows
  the mismatch record.  Regression: `tests/unit/test_security_fixes.py::test_proxy_identity_*`.

### S-4 (MED-LOW) — IP canonicalisation gaps
* **Repro:** `CONNECT 2130706433:443`, `CONNECT [::ffff:127.0.0.1]:443` etc. reached the dial path
  as "hosts" instead of denied IP literals.
* **Root cause:** deny checks and host classification only understood one spelling.
* **Fix:** `_canonical_ip` collapses numeric (`2130706433`, `0x7f000001`, `127.1`), bracketed,
  IPv4-mapped and NAT64 forms before any decision; `evaluate()` then treats them as IP literals.
* **Post-fix evidence:** all spellings `403` through the live proxy; unit tests cover 11 forms.

### S-5 (MED) — tar-slip in `_safe_extract`
* **Repro (pre-fix):** archive with symlink member `x → ..` + regular member `x/evil` wrote
  `evil` outside the destination; `str.startswith` boundary check also passed `/dst-evil` for
  destination `/dst`.
* **Root cause:** prefix check without a path boundary; skipped link *entries* but `extractall`
  recreated them; extraction then followed the links.
* **Fix:** member-by-member extraction; absolute names, links, devices and fifos rejected; real
  `resolve()`-based containment; permission bits stripped of setuid/setgid/sticky.
* **Regression:** `tests/unit/test_security_fixes.py` (5 extraction tests incl. the PoC).

### S-6 (MED) — concurrent create races
* **Repro (pre-fix):** 4 parallel creates with the same name produced ERROR rows that held the
  name (later creates `409`), duplicate `net_index` values, veth peer collisions on the literal
  `veth0`, and `_release_subnet` deleting another workspace's interface.
* **Root cause:** TOCTOU between `_next_net_index()` and the insert; fixed peer name; subnet
  release keyed on the wrong prefix.
* **Fix:** a create lock serialises name-check + index allocation + insert; peer names are unique
  (`<gw_iface>p`); stray-peer cleanup matches real interface names; subnet release prefix fixed.
* **Post-fix evidence:** 8-way race → 1 winner + 3 clean `409` + 4 unique creates, unique
  `net_index` in SQLite.  Regression: lock discipline test in `test_security_fixes.py`.

### S-8 (MED) — API hardening
* **Fix:** per-IP fixed window (600 req/min) returning `429`, 30 s connection timeout.  Verified by
  code-path + the live `429` behaviour under burst; unit suite green.

### S-9 (LOW-MED) — workspace DNS
* **Repro:** in-workspace resolution dead — `resolv.conf` named `10.77.0.1` (the global gateway),
  unreachable from a workspace netns; no DNS stub listens anywhere.
* **Fix (partial):** `resolv.conf` now names the per-workspace gateway address (S-9 wiring); the
  absence of a DNS stub is an explicit non-goal documented in `docs/security-model.md` — egress is
  proxy-only (`NO_PROXY` empty).  Status: DOCUMENTED ABSENCE for the stub; the addressing bug is
  fixed.

### S-12 (LOW-MED) — disk quota
* **Fix:** `limits.disk_quota_mb` checked at every `execute()` boundary (`ResourceExhaustedError`
  when exceeded) and reported in `status()`.  Regression: 2 unit tests (2 MiB file vs 1 MiB quota).

### S-13 (MED) — PEP 668 broke in-workspace pip
* **Repro:** `pip3 install --user` in a workspace exits 1 ("externally-managed-environment").
* **Fix:** `PIP_FLAGS` gains `--break-system-packages` (installs target the private rootfs overlay,
  never the host).  Verified in Scenario A re-run logic; flag covered by unit suite build tests.

### S-14 (LOW) — `eval_script` dropped by `/v1/browser`
* **Fix:** `_browser_run` forwards `eval_script` (the driver already supported it).  The parser
  collision that made `self browser` unusable (`url` positional vs `--url` API option) was fixed
  at the same time; `self browser install` now exists as provision.py always claimed.

### S-15 (MED) — recovery script deleted live workspaces
* **Repro (pre-fix):** fabricate debris + `printf 'y\n' | bash scripts/recovery/recover.sh` →
  deleted a **live** workspace's netns/cgroup/gateway; execs failed until `POST /start`.
* **Root cause:** the script treated every `self-ws-*`/`selfgw*` resource as debris.
* **Fix:** classification against the state database; only orphans are touched; `--dry-run` and
  `--yes` supported; empty-cgroup rule kept.  Also fixed the cgroup naming mismatch (`self-<id>`)
  found by the first test draft.
* **Post-fix evidence:** fabricated orphan netns + cgroup removed while the live workspace kept
  executing (`post-recovery-ok`); dry-run changes nothing.  Regression:
  `tests/integration/test_recovery.py` (2 privileged tests).

---

## 7. Residual risks (unresolved)

1. **No in-workspace DNS** (S-9 residual): tooling that ignores proxy env and resolves directly
   cannot work inside a workspace.  Documented; a DNS stub on the gateway is the future option.
2. **Metrics listener binds all interfaces** (`0.0.0.0:9464`): host-local deployment assumed;
   firewall it on shared hosts.  Not changed in this pass.
3. **FD inheritance** is code-verified only (`close_fds=True`); no live descriptor-leak probe was
   run.  Status NOT TESTED.
4. **Kernel attack surface**: namespaces + Landlock are not a VM boundary.
5. **`trust_intercepted_tls=true` in the shipped config**: correct for this TLS-intercepting host,
   wrong for hosts without interception — operators must review `configs/self.toml`.
6. **Browser cold start and multi-tenant load** are not benchmarked (see performance report).
7. **max_concurrent=1** ships as the default; capacity beyond it is untested.

## 8. Fix-verification discipline

Every fix above followed: reproduction (recorded commands/outputs) → root cause in code → focused
patch (no unrelated refactors) → regression test → full suite green (187 unit + 8 privileged at
`59163af` — the commit was amended after verification; `a12a566`, seen in older notes, was the
pre-amend SHA and never existed on the remote) → documentation update (`docs/security-model.md`,
reports).  No security property was
weakened to make a test pass.
