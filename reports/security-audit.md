# SELF — Security Audit

**Date:** 2026-12-13 · **Scope:** the SELF sandbox and the isolation design we control around it.
Legend: **VF** verified · **DL** limitation · **PP** potential problem · **RI** recommendation · **AP** needs permission.

> No credential, token, or key value appears in this report. Inspection commands that could print secrets
> were filtered (`env | sed -E 's/=.*/=<redacted>/'`); the SELF tooling applies the same redaction
> automatically (`infrastructure/core/redact.py`).

## 1. Identity and privilege

| Item | Finding | Class |
|---|---|---|
| Session user | `user`, uid 1001, gid 1001 | VF |
| Supplementary groups | `sudo` (27), `users` (100) | VF |
| Passwordless sudo | **yes** — `sudo -n true` returns 0 | VF |
| Effective root available to any `user` process | yes, via `sudo` | VF |
| Provider boundary | E2B microVM; the *outside* is unprivileged, the *inside* is fully root | VF |
| Control-plane runtime user | will be `user` (1001) — never root | RI |
| Workspace runtime user | uid/gid **1000** mapping inside a user namespace, or `user` with `no_new_privs` + Landlock when userns is unavailable | RI |

**PP-4 — Passwordless sudo means there is no privilege boundary *within* the sandbox.** Every security
property SELF claims must come from mechanisms it applies itself (namespaces, cgroups, dropped privileges,
Landlock, scrubbed env), not from Unix permission bits. Corollary: a compromised control plane is a
compromised sandbox. Containment therefore targets **(a)** untrusted *code* inside workspaces and **(b)**
accidental damage from our own tooling, and the environment must be treated as disposable (all state that
matters is committed to Git or exported as artifacts).

## 2. Secrets handling

| Item | Finding | Class |
|---|---|---|
| Secrets present in env | `GH_TOKEN`, `GITHUB_TOKEN`, `E2B_SANDBOX`, `E2B_SANDBOX_ID`, `E2B_TEMPLATE_ID`, `E2B_EVENTS_ADDRESS` | VF |
| Secrets on disk in repo | none (verified: only `README.md` and `.git`) | VF |
| Git remote auth | HTTPS with token injection by the platform (no credential file read) | VF |
| `.git/config`, `.git-credentials` | excluded from snapshots by the platform | VF |

**PP-7 — Environment inheritance is the main secret-leak vector.** `GH_TOKEN`/`GITHUB_TOKEN` are exported
into every descendant process. Untrusted code in a workspace must never see them.

**RI-4 — Implemented mitigations:**
1. `infrastructure/core/redact.py` — a `Redactor` that scrubs values of any variable matching
   `*TOKEN*`, `*KEY*`, `*SECRET*`, `*PASSWORD*` from log records, exception text, and captured stdout.
   Applied to *all* logging and to every audit record.
2. `infrastructure/execution-runtime/env.py` — workspace environments are built from an **allowlist**
   (`PATH`, `HOME`, `LANG`, `TERM`, `TMPDIR`, `SHELL`, `USER`, `LOGNAME`, `PWD`, `SELF_*`).
   `GITHUB_TOKEN`, `GH_TOKEN`, `E2B_*`, `AWS_*`, `GOOGLE_*` are dropped. Credential injection into a
   workspace is an explicit, logged, per-workspace policy decision (`workspace.allow_git_credentials`).
3. `var/secrets/` is mode `0700`, git-ignored, and never bind-mounted into workspaces.
4. `/proc/<pid>/environ` of the control plane is not readable from a workspace because workspaces live in
   their own **PID namespace** (control-plane PIDs are invisible).

## 3. Kernel and LSM posture

| Control | State | SELF action |
|---|---|---|
| ASLR | `randomize_va_space=2` (on) | none needed (VF) |
| `kptr_restrict` | `0` | cannot change (AP-1); mitigated by PID-namespace isolation |
| `dmesg_restrict` | `0` | cannot change (AP-1); workspace has no `CAP_SYSLOG` |
| `ptrace_scope` | `0` | PID namespace isolates siblings; `no_new_privs` prevents privilege gain |
| Landlock LSM | available | **used** for file-system allowlisting of the workspace tree |
| SELinux | `selinuxfs` mounted, no policy in force | not relied upon (DL-8) |
| AppArmor | absent | not available (DL-8) |
| seccomp | kernel supports BPF; no filter on current shell | optional profile compiled from source; `no_new_privs` always set |
| User namespaces | enabled (`max_user_namespaces=15734`) | used to map a non-root uid for workspace processes |
| cgroup v2 `nsdelegate` | enabled | cgroup namespace delegated per workspace |
| `PR_SET_NO_NEW_PRIVS` | not set on current shell | **always set** for workspace processes before exec (kills `setuid` escalation, incl. `sudo`) |

**DL-8 — No mandatory access control policy.** SELinux is not enforcing and AppArmor is absent, so a
kernel-exploit-style escape is mitigated only by namespaces. This is exactly why the architecture keeps the
`Runtime` interface pluggable: on a host with KVM the same interface is served by Firecracker, giving
hardware isolation. Documented in `docs/architecture.md` §Runtime backends.

## 4. Isolation design and its threat model

**What the workspace sandbox stops (each item has an automated test in `tests/integration`):**

| Threat | Mechanism |
|---|---|
| Reading host files outside the project (`/etc/shadow`, `/home/user/.ssh`, repo `.git`) | read-only bind mounts of `/usr /bin /sbin /lib*` only; a minimal synthetic `/etc`; Landlock rules; no bind of `/home/user` |
| Escaping the sandbox root via `..` / symlink / `chroot`-escape | `pivot_root`-class chroot + `CLONE_NEWNS` (private mount namespace, `mount --make-rprivate`) |
| Signalling or ptracing control-plane processes | `CLONE_NEWPID` + `CLONE_NEWUTS` + `CLONE_NEWIPC` |
| Consuming all RAM / fork bombing the host | cgroup v2 `memory.max`, `pids.max`, `cpu.max` |
| Running forever / runaway daemon | wall-clock timeout, process-group kill (`SIGTERM` → `SIGKILL`) |
| Privilege escalation via `sudo`/setuid binary | `no_new_privs=1` + unprivileged uid + `/etc/sudoers` absent from the sandbox |
| Reaching `sshd`/`rpcbind`/provider daemon on the host netns | `CLONE_NEWNET` with only a gateway veth |
| Reaching cloud metadata (`169.254.169.254`) | no route to `169.254.0.20/30` in the workspace netns; gateway also denies the range |
| Exfiltrating via arbitrary internet hosts | egress gateway allowlist (CONNECT proxy) |
| Reading injected secrets | scrubbed environment allowlist + redaction in logs |

**What the sandbox deliberately does *not* stop (honest limitations):**

| Limitation | Reason | Compensating control |
|---|---|---|
| Kernel-level container escape (a kernel 0-day) | we share the E2B VM kernel; no KVM for a second boundary | treat sandbox as disposable; no long-lived secrets on the host; documented path to Firecracker backend |
| Timing/side-channel attacks between workspaces | same kernel, same CPU | single-workspace default; not a multi-tenant cloud |
| Denial of service at the provider/VM level | we cannot set host sysctls | cgroups plus external supervision (`scripts/self-supervisor.sh`) |
| Modification of the workspace image between creation and use by the same user | the `user` account owns `var/` | workspace images are *generated* from `environments/` manifests each time, not hand-edited |

## 5. Supply-chain posture

| Item | Finding | Class |
|---|---|---|
| Python deps | installed into `var/venv` with **pinned versions** in `requirements.lock` | RI |
| Node deps | `package-lock.json`-style pinning via explicit versions (`@sparticuz/chromium@131.0.1`, `playwright-core@1.49.1`) | RI |
| Dependency scanning | `pip-audit` cannot run (needs `pypi.org` — actually reachable, will be attempted); `npm audit` requires the registry — reachable | RI |
| Artifact integrity | SHA-256 recorded for each materialised workspace image and browser bundle | RI |
| Ability to `apt install` security updates | blocked (DL-1) | documented, AP-3 |

## 6. Findings requiring permission (**not performed**)

| # | Request | Rationale |
|---|---|---|
| AP-1 | Allow changing `/proc/sys/kernel/{kptr_restrict,dmesg_restrict,yama/ptrace_scope}` at image build | Hardening of the sandbox VM |
| AP-6 | Block `169.254.169.254` in the provider's network filter | Removes metadata reachability entirely |
| AP-7 | Provide a secrets manager (or an explicit per-workspace credential-injection policy) | Avoid env-based token inheritance |
| AP-8 | Provide `/dev/kvm` (or a host with KVM) for the Firecracker backend | Turns a shared-kernel boundary into a hardware boundary |

## 7. Compliance statement

- No sandbox escape was attempted, and none is attempted by the shipped code paths.
- No host file outside `/home/user/dev-environment` (and `/tmp` for build scratch) was modified.
- No firewall, sysctl, or provider setting was changed.
- No secret value was written into any report, log, test fixture, or commit.
- All destructive operations in the SELF CLI are (a) confined to `var/`, (b) refused when the target is
  outside it, and (c) require `--force` plus an explicit workspace id.
