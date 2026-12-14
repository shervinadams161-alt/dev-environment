# Performance baseline — SELF dev-environment

**Measured:** 2026-12-14 on the audit host (Linux 6.1.x, 2 vCPU-class container, cgroup v2).
**Branch:** `arena/15fd8d59-dev-environment`. Every number below was produced by a command recorded
in this engagement; nothing is extrapolated or estimated.  Where a metric was not measured it says
**NOT MEASURED** — no placeholders.

Measurement method: Python `time.perf_counter()` around HTTP calls to `self serve`
(`127.0.0.1:8420`) and around `POST /exec` round trips (includes namespace setup + entry script +
process run), plus `/proc` and cgroup counters read directly.

## 1. Control-plane API latency (n=50 each)

| Endpoint | median | min | max |
|---|---|---|---|
| `GET /v1/workspaces` | 1.5 ms | 1.0 ms | 9.5 ms |
| `GET /v1/health` | 2.6 ms | — | — |

## 2. Execution round trip (`POST /exec`, `true`)

| Condition | n | median | min | max |
|---|---|---|---|---|
| Pre-degradation (before S-16 diagnosis) | 10 | 250 ms | — | — |
| Post-cleanup, pre-fix | 5 | — | 213 ms | 275 ms |
| **Post-fix (S-16 fixed)** | 20 | **203 ms** | 199 ms | 263 ms |
| `python3 -c 'pass'` post-fix | — | 270 ms | — | — |
| Degraded state (S-16 storm, for contrast) | — | ~28 s → **~95 s** | — | — |

The exec round trip includes: `unshare` (mount/pid/uts/ipc), `ip netns exec` when networking is
on, chroot + overlay mount, cgroup attach, Landlock application and process reaping.  Isolated
costs: `sudo` 7 ms; `ip netns exec` + `unshare` + `true` 133 ms.  The entry-script constant cost
during the S-16 storm was ~28 s — all of it mount-table time.

## 3. Workspace lifecycle (n=3, `base` profile, medians)

| Operation | median | runs |
|---|---|---|
| create (record + rootfs + netns + cgroup + ready) | 637 ms | 612 / 649 / 637 ms |
| stop | 34 ms | 34 / 34 / 34 ms |
| start | 337 ms | 337 / 327 / 338 ms |
| remove (delete + teardown) | 41 ms | 41 / 40 / 42 ms |

## 4. Storage (exec wall time, 100 MiB file in `/workspace`)

| Operation | wall | implied throughput |
|---|---|---|
| write 100 MiB (`dd`) | 327 ms | ≈ 306 MiB/s |
| read 100 MiB (`cat > /dev/null`) | 254 ms | ≈ 394 MiB/s |

## 5. Memory

| Measurement | Value |
|---|---|
| Control-plane (`self serve`) RSS | 32 MiB |
| Workspace cgroup `memory.current` after exec (includes page cache) | 103 MiB |
| Workspace cgroup `memory.peak` during the same exec | 114 MiB |
| OOM threshold behaviour | allocation past `memory_max` (128 MiB test) killed the payload (`oom_killed=true`, exit 1) |
| Idle memory with no workspaces | NOT MEASURED separately (control-plane RSS above is the meaningful number) |

## 6. Logs and output bounds

| Measurement | Value |
|---|---|
| Log growth per exec producing 5 MB stdout | +1,050,636 bytes (capture capped at `limits.max_output_bytes` = 1 MiB) |
| Long-run log growth / rotation behaviour | NOT MEASURED (rotation exists per `core/logging`, not benchmarked) |

## 7. Not measured in this pass

| Metric | Status | Reason |
|---|---|---|
| Browser cold start (`self browser install` + first screenshot) | NOT MEASURED | provisioning downloads/stages ~200 MiB per workspace; timed run not repeated after the baseline scenario (Scenario B completed successfully but its startup was not separately timed) |
| Concurrent capacity beyond `max_concurrent=1` | NOT MEASURED | shipped config caps concurrency at 1; raise `limits.max_concurrent` to benchmark |
| Multi-tenant throughput / sustained load | NOT MEASURED | out of scope for the single-host audit |
| Network egress throughput through the gateway | NOT MEASURED | correctness probed instead |

## 8. Reproduction

* API latency: loop 50 × `GET` with `perf_counter`.
* Exec latency: loop `POST /v1/workspaces/<id>/exec {"argv":["true"]}`.
* Lifecycle: `POST /v1/workspaces`, `…/stop`, `…/start`, `DELETE`, each timed, ×3.
* Storage: exec `dd if=/dev/zero of=/workspace/blob bs=1M count=100`.
* RSS: `VmRSS` from `/proc/<pid>/status` of the serve process.
* S-16 degradation/cleanup numbers: `/proc/self/mounts` line counts before/after 20 execs
  (1 → 1 after the fix; 32,768 stacked lines at the peak of the storm).
