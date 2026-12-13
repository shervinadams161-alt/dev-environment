# SELF — Hardware & Resource Inventory

**Date:** 2026-12-13 · **Source:** `/home/user/dev-environment` sandbox
Legend: **VF** verified fact · **DL** detected limitation · **RI** recommended improvement · **AP** needs permission.

## 1. Compute

| Resource | Value | Class |
|---|---|---|
| CPU vendor/model | GenuineIntel, Intel(R) Xeon(R) Processor @ 2.60 GHz (family 6, model 106, stepping 6) | VF |
| Logical CPUs | 2 (`nproc`, `On-line CPU(s) list: 0,1`) | VF |
| Topology | 1 socket × 1 core × 2 threads | VF |
| BogoMIPS | 5200.02 | VF |
| Caches | L1d 48 KiB, L1i 32 KiB, L2 1.3 MiB, L3 54 MiB (host-level reporting) | VF |
| NUMA | 1 node (CPUs 0–1) | VF |
| Notable ISA flags | `avx2`, `avx512f/dq/bw/vl/vnni`, `aes`, `sha_ni`, `fsgsbase`, `rdpid`, `movbe`, `smap`, `smep`, `umip` | VF |
| Virtualisation support | guest of KVM; **no nested `/dev/kvm`** | VF (DL-2) |
| Mitigations reported | `Meltdown/L1TF/MDS` not affected; `Retbleed (indirect target selection)` mitigated; `Spectre v2` mitigated via `ibrs_enhanced` + return thunks | VF |

**Capacity planning for SELF:**
- 2 vCPU total. Reserve 0.5 vCPU for the control plane and proxy; per-workspace `cpu.max` quota default
  **1.0 CPU** (100 000 µs / 100 000 µs period) with a hard cap of 1.5.
- Concurrency default: **1 workspace** (configurable to 2). A third concurrent workspace is technically
  startable but will oversubscribe CPU.

## 2. Memory

| Metric | Value | Class |
|---|---|---|
| `MemTotal` | 4 034 452 kB (3.85 GiB) | VF |
| `MemAvailable` (idle) | ≈ 3.73 GiB | VF |
| Idle footprint | ≈ 220 MiB (systemd, sshd, networkd, journald, rpcbind, chronyd, envd) | VF |
| `SwapTotal` | 0 | VF (DL-4) |
| `/dev/shm` | tmpfs, 2.0 GiB | VF |
| `memory_recursiveprot` | enabled on `/sys/fs/cgroup` → per-workspace memory is charged recursively (good: grandchildren are accounted) | VF |

**Memory budget shipped as defaults** (`configs/self.toml`):

| Consumer | Budget |
|---|---|
| Control plane + API + proxy | 256 MiB |
| Workspace (default profile) | 768 MiB (`memory.max`) |
| Workspace (build profile) | 1536 MiB |
| Headless browser inside a workspace | counts against its workspace’s limit (single-process Chromium ≈ 250–400 MiB) |
| Reserve for kernel/page cache | ≈ 512 MiB |

With 3.85 GiB total, one default workspace + browser fits comfortably; two workspaces each running a
browser do not. **RI:** enforce `max_concurrent_workspaces = 1` on hosts with < 6 GiB.

## 3. Storage

| Mount | Device | FS | Size | Used | Avail | Class |
|---|---|---|---|---|---|---|
| `/` | `/dev/vda` | ext4 | 21 GB | 814 MB (4 %) | 20 GB | VF |
| `/dev` | devtmpfs | devtmpfs | 2.0 GB | 0 | 2.0 GB | VF |
| `/dev/shm` | tmpfs | tmpfs | 2.0 GB | 0 | 2.0 GB | VF |
| `/run` | tmpfs | tmpfs | 788 MB | 288 K | 788 MB | VF |
| `/run/lock` | tmpfs | tmpfs | 5.0 MB | 0 | 5.0 MB | VF |

**RI:** SELF keeps all mutable state under `var/` in the repository (git-ignored):
`var/workspaces` (project trees), `var/images` (workspace images/overlays), `var/artifacts`,
`var/snapshots`, `var/logs`, `var/run` (sockets/state), `var/secrets` (mode 0700, never committed).
Default retention policy (implemented): max 5 GiB for artifacts, max 10 snapshots per workspace,
workspace disk guarded by a `disk_quota_mb` setting enforced at creation time.

## 4. Accelerators

| Item | Finding | Class |
|---|---|---|
| GPU | none (`/dev/dri` absent) | VF |
| CUDA / ROCm | absent | VF |
| Vulkan / SwiftShader | no system driver; SwiftShader shipped *inside* `@sparticuz/chromium` | VF |

**DL-6:** No GPU ⇒ no in-sandbox LLM inference. SELF’s model routing must target an external/cloud
model endpoint; the research document’s `model-router` component stays a thin adapter.

## 5. Kernel resource-control facilities (the basis for isolation)

| Facility | Status | Class |
|---|---|---|
| cgroup v2 unified hierarchy | mounted rw, `nsdelegate,memory_recursiveprot` | VF |
| Controllers available | `cpuset cpu io memory hugetlb pids` | VF |
| Create child cgroups + set `memory.max` | verified working (100 MiB limit applied) | VF |
| `systemd-run --scope -p MemoryMax=` | works | VF |
| `pids.max` | available via controller | VF |
| `io.max` | available (device-based) | VF |
| Namespaces: mount, pid, uts, ipc, net, user, cgroup | verified mount/pid/uts/ipc/net; user ns works unprivileged | VF |
| Landlock LSM | present in `/sys/kernel/security/lsm` | VF |
| Seccomp-BPF | kernel-supported, no compile toolchain dependency (`gcc` present if needed) | VF |
| OverlayFS | supported | VF |
| `/proc/sys/fs/binfmt_misc` | not required | — |

## 6. Reference measurement (idle, 2026-12-13)

```
$ free -m
               total        used        free      shared  buff/cache   available
Mem:            3939         219        3538           1         110        3610
$ df -h /
Filesystem      Size  Used Avail Use% Mounted on
/dev/root        21G  814M   20G   4% /
$ ps -eo pid,user,rss,comm --sort=-rss | head -5
   1229 root     18380 envd
      1 root     11708 systemd
   1931 root     10444 python3
    318 root      8980 sshd
```

These numbers are written to `artifacts/tests/inventory-<timestamp>.json` by
`scripts/inspect-environment.sh` so that later drift can be detected.
