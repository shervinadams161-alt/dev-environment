# Security policy

## Reporting a vulnerability

Report privately via GitHub Security Advisories ("Security" tab → "Report a vulnerability") or by
email to the maintainers listed on the repository. **Do not open a public issue.**

Please include: affected component, reproduction steps, and whether the issue allows escaping a
workspace. Expect an acknowledgement within 7 days.

## Threat model — what SELF is defending against

SELF runs code that an AI agent wrote, which means code that may be wrong, may be adversarial, or may
be subtly compromised through a dependency. The threat model is written down because a sandbox whose
boundaries are implicit cannot be evaluated.

### In scope (defended)

| Threat | Control | Verified how |
|---|---|---|
| Agent reads host files outside its workspace | chroot + Landlock ABI v2 + synthetic `/proc` | `tests/integration/test_resource_limits.py::test_filesystem_isolation` |
| Agent exhausts host memory | cgroup v2 `memory.max` + `oom.group` | allocation past the limit is OOM-killed; `memory.events` shows `oom_kill` |
| Agent forks until the host dies | `pids.max` | cgroup counters |
| Agent pins the CPU | `cpu.max` quota | cgroup accounting |
| Agent reaches the cloud metadata endpoint | link-local ranges denied **in code** | `169.254.169.254` → 403 through the gateway, `EHOSTUNREACH` from the netns |
| Agent reaches other private hosts | netns blackhole routes + on-link gateway only | `10.0.0.1`, host `:22`, host `:111` all unreachable |
| Agent reaches arbitrary internet hosts | allowlisting proxy: default deny | `example.com` → 403 |
| Agent escalates via setuid | `setpriv --no-new-privs` | `/proc/self/status` shows `NoNewPrivs: 1` |
| Agent leaks host environment/credentials | `env -i` + rebuild from an explicit allowlist | `SELF_API_TOKEN` is absent inside the sandbox |
| Agent leaves daemons behind | `cgroup.kill` + whole-process-group kill, timeouts | executions terminate as a unit |
| Unauthenticated remote control of the host | bearer token; server refuses non-loopback bind without one | `test_refuses_to_bind_a_public_address_without_a_token` |
| Secrets in logs | redaction pass in `core/redact.py`, token masked in `/v1/config` | `test_config_endpoint_never_leaks_the_token` |

### Out of scope (explicitly not defended)

1. **Kernel exploits.** Namespaces + cgroups + Landlock are not a microVM. A kernel-level bug allows
   escape. There is no `/dev/kvm` and no container runtime on the target host, so Firecracker and
   gVisor **cannot be installed here**. This is the single largest limitation of this build.
2. **Side channels** (Spectre-class, cache timing).
3. **A compromised control plane.** If the SELF process itself is owned, the workspaces are owned.
4. **Hostile browser content at the same privilege as the code under test.** Chromium runs *inside*
   the sandbox, sharing its trust domain.
5. **Supply-chain compromise of pinned dependencies** beyond version/hash pinning.

## Least privilege

- The sandboxed payload runs as an unprivileged uid (default 1000) with `NoNewPrivs: 1` and an empty
  capability set (`CapPrm: 0`, `CapEff: 0`).
- The control plane never runs as root. It uses `sudo -n` for exactly two operations: creating cgroups
  and creating veth pairs / namespaces. Both are documented in `docs/operations.md` §9.
- No `iptables`/`nft` manipulation, no firewall disabling, no global sysctl changes except
  `net.ipv4.ip_nonlocal_bind` (needed to bind a workspace's gateway address).

## Secrets

- Never committed. `.env` and `var/` are gitignored; `var/run/preview.token` is generated locally.
- Redacted from logs and from API responses (`api.token` renders as `"[set]"`).
- Git credentials are **opt-in per workspace** (`allow_git_credentials`), and every injection logs
  `security.git_credentials_injected`.

## Audit

Every execution, egress decision and state transition is written to the `audit_events` table and to
`var/logs/self.log` (JSONL). Denials record the reason, e.g. `denied network 169.254.0.0/16`.

## Dependency surface

The control plane is **standard library only** (`requirements.txt` is deliberately empty and says why).
The single external runtime is the pinned browser bundle (`requirements-browser.txt`:
`@sparticuz/chromium@131.0.1`, `playwright-core@1.49.1`), fetched from npm only when browser automation
is first used, with a SHA-256 manifest.

## Hardening checklist for operators

- [ ] `SELF_API_TOKEN` set and not shared; `api.bind` loopback unless a preview demands otherwise.
- [ ] `SELF_METRICS_BIND=127.0.0.1` if the host is not isolated.
- [ ] `SELF_ALLOW_ALL_EGRESS` left `false`.
- [ ] `limits.max_concurrent` sized to real memory (no swap on the reference host).
- [ ] `var/` on a filesystem with a quota; snapshots pruned (`storage.snapshots_per_workspace`).
- [ ] Audit events shipped off-host before the retention window closes.
