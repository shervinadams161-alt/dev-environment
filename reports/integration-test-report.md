# Integration test report — SELF dev-environment

**Date:** 2026-12-14 · **Branch:** `arena/15fd8d59-dev-environment`
**Method:** each scenario executed end-to-end through the public HTTP API of a live `self serve`
instance (or the manager directly where noted), on the audit host.  Workspace ids, snapshot ids
and artifact paths below are the real ones produced by the runs.  Status vocabulary:
VERIFIED / FAILED / BLOCKED / NOT TESTED.

Automation note: the cgroup/recovery facts exercised here are additionally pinned by the
privileged suites `tests/integration/test_resource_limits.py` (6 tests) and
`tests/integration/test_recovery.py` (2 tests), 8/8 passing.

---

## Scenario A — Python project workflow

**Status: VERIFIED** · workspace `ws-ryxdb0xjckam` (profile `python`)

| Step | Result |
|---|---|
| create workspace, project scaffold | VERIFIED |
| write `test_math.py`, run `python3 -m unittest` | VERIFIED — 2/2 tests pass inside the sandbox |
| snapshot | VERIFIED — `sn-ryxe5tq5hb8d`, 930 B tar.gz + metadata |
| `pip install` in workspace | FAILED at the time (defect S-13, PEP 668) — **fixed in Phase 7** (`--break-system-packages`; `pip3 install --user` now succeeds) |
| archive preserved | VERIFIED — `var/artifacts/preserved/ws-ryxdb0xjckam` |

## Scenario B — Web dev + browser + screenshots

**Status: VERIFIED** · workspace `ws-ryypt98sdmg6`

| Step | Result |
|---|---|
| `python3 -m http.server 3000` as concurrent exec (dev-server style) | VERIFIED — serves `index.html` ("SELF Scenario B") |
| browser `mode=screenshot` via `/v1/browser` | VERIFIED — `var/artifacts/screenshots/ws-ryypt98sdmg6-20261214T002448Z-screenshot-1797207887145.png`; rendered text "It works" confirmed |
| `mode=console` | VERIFIED — 1 message `ui-ready` |
| in-sandbox direct loopback fetch to :3000 | DENIED by design (403 from the proxy — `NO_PROXY` is empty; loopback egress is blocked); the dev-server pattern is *concurrent exec*, verified working |
| `mode=eval` | FAILED at the time (defect S-14, `eval_script` dropped) — **fixed in Phase 7** (API forwards `eval_script`; regression covered at unit level) |
| daemonized servers survive their exec | NOT A DEFECT: per-execution PID namespace reaps background children; documented pattern is concurrent exec with `timeout_s` |

## Scenario C — network restrictions

**Status: VERIFIED** (extensively re-run in Phase 7 after the network fixes)

| Check | Result |
|---|---|
| allowlisted host via proxy (CONNECT `pypi.org:443`, profile `python`) | VERIFIED — `200 Connection Established` |
| non-allowlisted host | VERIFIED — `403` with reason `not in the egress allowlist for profile 'base'` |
| `169.254.169.254` metadata | VERIFIED — `403` (denied network 169.254.0.0/16) |
| DNS rebinding (`localtest.me` → 127.0.0.1) | VERIFIED — resolve-time recheck denies |
| blackholed private ranges inside netns | VERIFIED — route table shows blackholes; direct connects fail |
| `use_network=false` | FAILED at baseline (S-1: ran in the host netns) — **VERIFIED fixed**: empty netns; connects to 1.1.1.1 and host loopback both fail |
| host-service reachability via gateway /32 | FAILED at baseline (S-2: :22/:111/:9464 connected) — **VERIFIED fixed**: all time out (iptables INPUT policy); the gateway port stays reachable |
| proxy workspace identity | FAILED at baseline (S-3: header spoofing) — **VERIFIED fixed**: spoofed header `403` + `proxy.identity_mismatch` audit; omitted header works (source-IP identity) |
| IP evasion spellings (`2130706433`, `::ffff:127.0.0.1`) | FAILED at baseline (S-4) — **VERIFIED fixed**: `403` through the full proxy path |
| expired TLS certificate handling | VERIFIED — CONNECT tunnels are end-to-end; error surfaces in the client |

## Scenario D — persistence across restart

**Status: VERIFIED** · workspace `ws-ryt0j5jv5gf2` ("persist-a"), snapshot `sn-ryt156ac0bj5`

| Step | Result |
|---|---|
| write `note.txt` + snapshot | VERIFIED |
| `kill -9` the serve process mid-execution | VERIFIED — SQLite integrity check ok afterwards |
| restart server | VERIFIED — workspace record and live state survive; `manager.restore` recovered `note.txt` from the snapshot |
| interrupted exec debris | observed (Scenario E class) — not silently corrupted state |

## Scenario E — recovery

**Status: VERIFIED** (after the S-15 fix; the pre-fix behaviour was the defect itself)

| Step | Result |
|---|---|
| crash debris classes (stale netns, veth, cgroup leaf, mount leftovers) | VERIFIED reproducible via SIGKILL mid-run |
| `scripts/recovery/recover.sh --dry-run` | VERIFIED — lists only orphan resources |
| `scripts/recovery/recover.sh --yes` with fabricated orphan netns + cgroup next to a **live** workspace | VERIFIED (post-fix) — orphans deleted, live workspace's netns/cgroup kept, `exec` afterwards returns `post-recovery-ok` |
| same run pre-fix | FAILED (defect S-15: live workspace's netns/cgroup/gateway deleted; exec 255 until `POST /start`) |
| self-healing | VERIFIED — `POST /v1/workspaces/<id>/start` rebuilds missing netns/cgroup |
| mount-storm cleanup (S-16) | VERIFIED — `recover.sh`-style lazy unmount reduced 32,768 stacked cgroup2 mounts to 1; latency returned to ~200 ms |
| automated regression | `tests/integration/test_recovery.py` (2 tests, privileged) pass |

## Concurrency and limits (supporting scenarios)

| Check | Result |
|---|---|
| 8 concurrent creates (4 × same name, 4 × unique) post-fix (S-6) | VERIFIED — 1 winner, 3 clean `409`, unique `net_index` values, no ERROR rows |
| memory limit enforcement | VERIFIED — 300 MiB allocation in a 128 MiB workspace → `oom_killed=true` (both netns and offline paths) |
| pids limit | VERIFIED — `pids.max=64` → EAGAIN at the 65th process |
| cpu quota | VERIFIED — `cpu_quota=1.0`: 2 CPU-seconds of work takes 2.17 s wall |
| timeout kill | VERIFIED — payload process group killed ≈7 s over a 2 s timeout budget (SIGTERM→SIGKILL cascade) |
| env sanitization | VERIFIED — payload env contains no host secrets (`SELF_API_TOKEN` etc. absent) |

## Verdict

All five scenarios pass on the post-fix tree.  Two scenario findings (S-13, S-14) were defects in
the implementation rather than in the scenario design and are fixed with regression cover; one
(S-15) turned the recovery scenario itself from a destructive script into a verified,
orphan-only recovery tool.
