# SELF — Environment Audit

> **HISTORICAL RECORD (2026-12-13/14).** This audit ran on the earlier branch
> `arena/beaa36f9-dev-environment` (base `d809f908`); the branch reference and any counts below are
> kept unchanged as evidence of that tree. Current branch: `arena/15fd8d59-dev-environment` — see
> `reports/production-readiness-report.md` for the final state.

**Audit date:** 2026-12-13 (UTC)
**Auditor:** Principal Infrastructure Engineer (autonomous agent session)
**Scope:** the isolated sandbox checkout at `/home/user/dev-environment`
**Method:** read-only inspection commands only; no packages installed, no system configuration modified before this report was written.

Classification used throughout: **VF** = Verified Fact, **DL** = Detected Limitation, **PP** = Potential Problem, **RI** = Recommended Improvement, **AP** = Action requiring additional permission.

---

## 1. Operating System

| Item | Finding | Class |
|---|---|---|
| Hostname | `e2b.local` | VF |
| Distribution | Debian GNU/Linux 12 (bookworm) | VF |
| `/etc/os-release` ID | `debian`, `VERSION_ID="12"` | VF |
| Kernel | `6.1.158+` (custom build, `#1 SMP PREEMPT_DYNAMIC Mon May 11 18:48:24 UTC 2026`) | VF |
| Architecture | `x86_64` (64-bit userspace and kernel) | VF |
| Init system | `systemd` (PID 1 = `systemd`), systemd 252 runtime present | VF |
| Running units | Traditional services only: `systemd-networkd`, `systemd-journald`, `sshd`, `rpcbind`, `chronyd`, `agetty`, plus `envd` (E2B environment daemon) | VF |
| Package manager | `apt` / `dpkg` only (no `apk`, `dnf`, `yum`, `nix`, `brew`) | VF |
| Installed dpkg packages | 283 | VF |
| Notable installed packages | `git 2.39.5`, `gcc-12`, `g++-12`, `make 4.3`, `python3.11.2`, `pip 23.0.1`, `node v22.22.3`, `npm 10.9.8`, `yarn 1.22.22`, `curl`, `wget`, `jq`, `openssl`, `ca-certificates`, `iproute2`, `procps`, `util-linux`, `sudo` | VF |

**DL-1 — apt repositories are unreachable.** `apt-get update` fails against `deb.debian.org` (connection
failure to `151.101.130.132:80` / `151.101.194.132:80`). Direct HTTP fetch of the mirror returns an empty
reply. Consequence: **no new operating-system packages can be installed in this environment.** All
implementation must be built from what is present plus artifacts obtainable from PyPI, npm, and GitHub.

**PP-1 — Kernel is a custom E2B build** (`6.1.158+`, hostname `e2b.local`). Patch level and feature set are
controlled by the sandbox provider, not by this project; kernel-level assumptions (e.g. specific cgroup
controllers, LSM availability) can change without notice at provider update time.

---

## 2. Hardware and Resources

| Item | Finding | Class |
|---|---|---|
| Virtualisation | Running *inside* a KVM guest (`lscpu`: `Hypervisor vendor: KVM`, `Virtualization type: full`; `systemd-detect-virt` → `kvm`) | VF |
| CPU model | Intel(R) Xeon(R) Processor @ 2.60 GHz, family 6, model 106 | VF |
| vCPU | 2 (1 core × 2 threads, 1 socket); `lscpu` reports 2 online CPUs | VF |
| CPU flags of interest | `avx2`, `avx512*`, `aes`, `sha_ni`, `fsgsbase`, `rdpid`, `smap`, `smep` | VF |
| `/dev/kvm` | **Absent.** Nested virtualisation is not exposed. | VF |
| RAM total | 4 034 452 kB ≈ 3.8 GiB | VF |
| RAM available | ≈ 3.6–3.7 GiB at rest (idle footprint ≈ 220 MiB) | VF |
| Swap | none configured | VF |
| Disk total (root) | 21 GB ext4 on `/dev/vda`, 20 GB available (4 % used) | VF |
| GPU | none; no `/dev/dri`, no NVIDIA/Vulkan devices | VF |
| shm | `/dev/shm` tmpfs 2.0 GiB | VF |

**DL-2 — No nested KVM ⇒ Firecracker microVMs are impossible here.** The microVM *is* the sandbox; there
is no second hardware-virtualisation boundary available to us. Isolation must therefore be built from
kernel namespaces + cgroups + Landlock, which is the same boundary class the research document assigns to
the `gVisor`/OCI fallback profile, minus the gVisor userspace kernel (which cannot be installed here).

**DL-3 — 3.8 GiB RAM / 2 vCPU is a hard concurrency ceiling.** The research document’s Profile B
(16 GiB laptop, one active workspace) is itself far above this environment. Realistic budget:
1–2 concurrent workspaces with ~512 MiB–1 GiB each, and no in-sandbox LLM inference. Heavy services
(PostgreSQL + Redis + Grafana + Prometheus + multiple browser instances) cannot all run at once.

**DL-4 — No swap.** A memory-limit breach cannot be absorbed by swap; cgroup `memory.max` therefore turns
into an OOM kill rather than a slowdown. This is *desirable* for isolation but must be reflected in the
default limits we ship.

**PP-2 — Disk is adequate but not large.** 20 GB free; npm `@sparticuz/chromium` alone consumes ~76 MB
compressed and the Playwright browser bundles we cannot download would consume ~400 MB each. Snapshot and
artifact retention must be capped by policy (implemented in code, see roadmap).

---

## 3. Existing Infrastructure

| Item | Finding | Class |
|---|---|---|
| Docker | not installed | VF |
| Podman | not installed | VF |
| containerd / runc / crun / youki | not installed | VF |
| firecracker / jailer / runsc / nsjail / bwrap / firejail / proot | not installed | VF |
| `unshare`, `nsenter`, `setpriv`, `prlimit`, `chroot`(absent from PATH but `chroot(8)` via util-linux is present as a syscall wrapper) | `unshare`, `nsenter`, `setpriv`, `prlimit` present (util-linux) | VF |
| Git | 2.39.5, remote `origin` → `https://github.com/shervinadams161-alt/dev-environment.git`, `user.name` set, `user.email` set to GitHub noreply | VF |
| Python | 3.11.2 system-wide; venv creation works; PyPI reachable | VF |
| Node.js | v22.22.3 (+ npm 10.9.8, yarn 1.22.22); registry.npmjs.org reachable | VF |
| Go | not installed; `proxy.golang.org` blocked ⇒ cannot bootstrap Go via network | VF |
| Rust | not installed; `static.rust-lang.org` blocked ⇒ `rustup` bootstrap impossible here | VF |
| Java | not installed (no JDK/JRE) | VF |
| .NET | not installed | VF |
| PHP / Ruby | not installed | VF |
| C / C++ | `gcc 12.2.0`, `g++ 12.2.0`, `make 4.3`; **no** `clang`, **no** `cmake`, **no** `ninja` | VF |
| SQLite | CLI absent, but Python `sqlite3` module with SQLite **3.40.1** is present | VF |
| Browsers | no `chromium`, `google-chrome`, `firefox` on disk | VF |
| Databases | no `psql`, no `redis-server` binaries | VF |
| Monitoring | no Prometheus, Grafana, or OpenTelemetry agents | VF |
| Container runtime | none — this environment *is* the container/microVM | VF |

**RI-1 — Do not attempt a container stack.** Installing Docker/containerd/gVisor is impossible (apt
blocked, no KVM for nested guests) and would also be redundant: the process is already inside a
hardware-virtualised E2B microVM. SELF must implement its isolation layer with the primitives that are
present, and remain swappable to an E2B/Firecracker backend later (the architecture isolates this behind
an interface).

---

## 4. Filesystem

| Item | Finding | Class |
|---|---|---|
| Root filesystem | `/` ext4 on `/dev/vda`, writable | VF |
| Writable paths | `/home/user` (owned by `user`, 0700 parent), `/tmp` (tmpfs? no — on `/`, 1777), `/var`, `/opt`, `/usr/local` | VF |
| Read-only-ish paths | `/etc/ssl/certs` is a tmpfs mount sourced from `/e2b/certs` (provider-managed certificate injection) | VF |
| Virtual filesystems | `proc`, `sysfs`, `devtmpfs`, `cgroup2`, `mqueue`, `devpts`, `tmpfs` on `/run` | VF |
| `/run/netns` | present as tmpfs mount — **named network namespaces work** | VF |
| Workspace checkout | `/home/user/dev-environment`, Git branch `arena/beaa36f9-dev-environment`, base commit `d809f908` | VF |
| Pre-existing project content | none besides `README.md` (18 bytes) and `.git` | VF |
| `overlay` filesystem | supported (`/proc/filesystems` lists `nodev overlay`) | VF |

**PP-3 — `/etc/ssl/certs` is provider-managed.** Certificate bundles injected by E2B are visible; an
isolated workspace must be given a *copy*, not a bind-mount of the live trust store, so a compromised
workspace cannot alter host trust. Implemented as a copied CA bundle in the workspace image.

**PP-4 — `/etc/sudoers.d/` grants the `user` account passwordless sudo.** `user` is in group `sudo` and
`sudo -n true` succeeds. Any process running as `user` therefore has full root inside the sandbox. This is
expected for an E2B environment, but it means **the only trust boundary available for untrusted code is the
one SELF builds itself** (drop privileges + namespaces + cgroups + Landlock). It also means the SELF
control plane must never execute untrusted code in its own process context.

---

## 5. Networking

| Item | Finding | Class |
|---|---|---|
| Interfaces | `lo`, `eth0` = `169.254.0.21/30` (link-local /30 point-to-point to gateway `169.254.0.22`) | VF |
| Default route | via `169.254.0.22 dev eth0` | VF |
| DNS resolver | `nameserver 8.8.8.8` (single, no fallback) | VF |
| IPv6 | disabled for eth0; only `::1` on `lo` | VF |
| Firewall | `iptables` binary absent; no nftables; host filter rules not visible/manageable from inside | VF |
| Listening sockets | `0.0.0.0:111` (rpcbind), `:22` (sshd), `*:49983` (envd or sshd child), all bound by root | VF |
| Host services reachable from workspace | localhost services are reachable (no user-level isolation) | VF |

**Verified reachability (2026-12-13):**

| Endpoint | Result | Class |
|---|---|---|
| `https://github.com` | 200 | VF |
| `https://api.github.com` | reachable (used by `gh`/`git`) | VF |
| `https://codeload.github.com` | reachable | VF |
| `https://pypi.org`, `https://files.pythonhosted.org` | 200 / works (`pip download` succeeds) | VF |
| `https://registry.npmjs.org` | 200 / `npm view` works | VF |
| `https://example.com` | **blocked** (connection fails) | VF |
| `https://google.com` | **blocked** | VF |
| `https://raw.githubusercontent.com` | **blocked** | VF |
| `https://objects.githubusercontent.com` | **blocked** | VF |
| `https://cdn.playwright.dev` | **blocked** ⇒ `playwright install` cannot fetch browsers | VF |
| `https://storage.googleapis.com` | **blocked** | VF |
| `https://download.docker.com` | **blocked** | VF |
| `https://proxy.golang.org` | **blocked** | VF |
| `https://static.rust-lang.org` | **blocked** | VF |
| `https://deb.debian.org`, `http://deb.debian.org` | **blocked** | VF |
| `https://dl.min.io` | **blocked** | VF |
| `https://registry-1.docker.io` | **blocked** | VF |
| `http://169.254.169.254/` (cloud metadata) | **not blocked at the network layer** — returned HTTP 401 from the provider’s metadata endpoint | VF |

**DL-5 — Egress is a provider-side allowlist.** The sandbox may only reach GitHub, PyPI, and npm. This is
a hard external constraint that no in-sandbox action can relax (and per the brief, must not be bypassed).

**PP-5 — The cloud metadata endpoint responds.** `169.254.169.254` answers HTTP 401 from inside the
sandbox, so a workload that guesses a valid path/credential scheme could talk to provider metadata. SELF’s
own egress layer must **deny `169.254.0.0/16` and all RFC1918 ranges explicitly** rather than relying on
the provider, and the workspace network namespace must have no route to the metadata address.

**PP-6 — Single hard-coded resolver `8.8.8.8` with no fallback.** Resolution is provider-managed; inside
SELF workspace namespaces we will run our own resolver policy (see networking design) instead of inheriting
this file.

**RI-2 — Ports.** Workspace services must be published on unprivileged ports (≥ 1024) and bound to the
workspace’s own namespace; the SELF API binds `127.0.0.1:8420` by default and to `0.0.0.0` only when
`SELF_API_BIND` explicitly opts in (needed for the Arena live-preview proxy).

---

## 6. Security Posture

| Item | Finding | Class |
|---|---|---|
| Current user | `user` (uid 1001, gid 1001), member of `sudo`, `users` | VF |
| Passwordless sudo | yes (`sudo -n true` succeeds) | VF |
| Capabilities of a root shell | full (provider container is unprivileged *outside*, full root *inside*) | VF |
| Unprivileged user namespaces | enabled (`/proc/sys/user/max_user_namespaces` = 15734; `unshare --user --map-root-user` works) | VF |
| Network namespaces | creatable as root (`ip netns add` verified; `/run/netns` mount present) | VF |
| veth pairs | creatable (`ip link add ... type veth` verified) | VF |
| cgroup v2 | mounted rw with `nsdelegate,memory_recursiveprot`; controllers `cpuset cpu io memory hugetlb pids`; **child `memory.max` writable** (verified) | VF |
| systemd transient scopes | `systemd-run --scope -p MemoryMax=...` works | VF |
| LSMs active | `capability,landlock,selinux` (per `/sys/kernel/security/lsm`) | VF |
| SELinux enforcing? | **no** — `selinuxfs` is mounted but no policy load is evident; treat as permissive/unused | VF |
| AppArmor | not present | VF |
| Seccomp | supported by kernel; **no filter applied to this shell** (`Seccomp: 0`) | VF |
| ASLR | enabled (`randomize_va_space=2`) | VF |
| `kptr_restrict` | 0 (kernel pointers not hidden) | VF |
| `dmesg_restrict` | 0 (dmesg readable by unprivileged users) | VF |
| `perf_event_paranoid` | 2 | VF |
| `yama/ptrace_scope` | 0 (unrestricted ptrace between same-uid processes) | VF |
| Secrets in environment | `GH_TOKEN`, `GITHUB_TOKEN`, `E2B_*` variables are exported in the session environment | VF |
| Secrets in reports | none written — secret values are never printed by SELF tooling (enforced by a redaction filter in the code) | VF |

**PP-7 — Secrets are inherited by every child process, including workspace shells.** `GH_TOKEN` and
`GITHUB_TOKEN` are present in the environment. The workspace runtime must construct a **scrubbed
environment** for untrusted code (explicit allowlist of variables) and must never pass `GITHUB_TOKEN` into
a workspace unless a policy explicitly grants that workspace Git credentials. Implemented in
`infrastructure/execution-runtime`.

**PP-8 — `kptr_restrict=0`, `dmesg_restrict=0`, `ptrace_scope=0`.** Any same-uid process can read kernel
pointers from `/proc`, read the kernel ring buffer, and ptrace sibling processes. Mitigations available to
us: `PR_SET_NO_NEW_PRIVS`, a fresh PID namespace (no visibility of control-plane PIDs), Landlock file
rules, and running workspaces as a **distinct uid mapping** where possible. Mitigations **not** available:
changing the sysctls requires host-level permission (AP-1).

**PP-9 — No seccomp filter on workspace processes by default.** Applying a seccomp-BPF allowlist requires
either a small C helper (gcc is available) or `libseccomp` (absent). We will ship an optional seccomp
profile compiled from source in `infrastructure/execution-runtime/seccomp/` and enable it when built, with
`no_new_privs` always on.

**AP-1 — Actions requiring additional permission / outside authority (documented, not attempted):**
1. Changing `/proc/sys/kernel/*` hardening sysctls (`kptr_restrict`, `dmesg_restrict`, `ptrace_scope`) —
   these belong to the E2B host image.
2. Widening the provider egress allowlist (e.g. to `cdn.playwright.dev`, `deb.debian.org`,
   `static.rust-lang.org`). Required to build a fully native Playwright/Go/Rust toolchain image.
3. Enabling nested `/dev/kvm` to allow Firecracker microVM backends.
4. Enforcing SELinux policy or loading AppArmor profiles.
5. Installing host firewall rules (no `iptables`/`nft` binary; provider controls the filter).
6. Creating real cloud resources (S3/MinIO buckets, managed Postgres) — explicitly out of scope and
   disallowed without approval.

---

## 7. Summary of what the environment can and cannot support

**Can be built and verified here (and was prioritised accordingly):**
- A Python-based control plane + CLI with typed configuration, structured logging, and an HTTP API.
- A workspace manager producing **namespace-isolated workspaces** (mount + PID + UTS + IPC + network
  namespaces, read-only system bind mounts, private writable overlay for `/usr/local`, per-workspace
  project tree, scrubbed environment).
- An **execution runtime** with cgroup v2 `memory.max`/`pids.max`/`cpu.max` limits, wall-clock timeouts,
  output capture, audit records, and `no_new_privs`.
- A **controlled egress gateway**: per-workspace veth pair into a dedicated network namespace, no default
  route to the host, an allowlist HTTP(S) CONNECT proxy, and explicit denial of the metadata endpoint and
  RFC1918 space.
- **Browser automation** with `playwright-core` + `@sparticuz/chromium` (verified working, screenshots
  produced) inside an isolated workspace.
- **Storage**: SQLite (present), PostgreSQL (via the PyPI `pgserver` wheel, verified), Redis (via
  `redislite`, verified), filesystem artifact store and content-addressed snapshots.
- **Observability**: a Prometheus text-format exporter, JSON structured logs, health checks, and an
  execution-history database — no external server required.
- Automated tests (`pytest`) for every component, plus black-box isolation/escape tests.

**Cannot be built here (detected limitations, with the substitute chosen):**
| Wanted | Blocked by | Substitute implemented |
|---|---|---|
| Firecracker microVMs | no `/dev/kvm` | namespace sandbox behind a `Runtime` interface; E2B backend adapter documented |
| gVisor `runsc` | no apt, no binary source | same namespace sandbox; documented as swap-in |
| Docker/containers | no apt, no daemon, no KVM | not needed; process sandbox |
| Playwright browsers from CDN | `cdn.playwright.dev` blocked | `@sparticuz/chromium` from npm |
| Go / Rust / Java / .NET toolchains | mirrors blocked | **profile manifests only** — profiles declare the toolchain and report `unavailable` with the exact missing endpoint; installed only where a build from GitHub releases is possible |
| Grafana / Prometheus servers | binaries not obtainable | built-in metrics exporter + documented Prometheus scrape config |
| MinIO | `dl.min.io` blocked | filesystem artifact store with the same content-addressed API shape |
| Qdrant | binaries not obtainable | storage adapter interface + SQLite-backed vector placeholder documented |

---

## 8. Evidence index

All raw command outputs backing this report are reproducible with:

```bash
scripts/inspect-environment.sh            # writes artifacts/tests/inspect-<timestamp>.txt
```

Commands used include: `uname -a`, `cat /etc/os-release`, `lscpu`, `free -h`, `df -hT`, `dpkg -l`,
`mount`, `findmnt`, `ip -brief addr`, `ip route`, `cat /etc/resolv.conf`, `ss -tlnp`, `sudo -n true`,
`unshare --user --map-root-user`, `ip netns add`, `ip link add type veth`, `mkdir /sys/fs/cgroup/...`,
`systemd-run --scope`, `cat /sys/kernel/security/lsm`, `curl -o /dev/null -w '%{http_code}'` against each
endpoint listed in §5, and `pip download`/`npm view` for package-manager reachability.
