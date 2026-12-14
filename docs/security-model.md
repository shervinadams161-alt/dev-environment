# SELF security model

This document states what the sandbox **guarantees**, what it **does not guarantee**, and where the
trust boundaries run.  It is the normative companion to
[`docs/architecture.md`](architecture.md) §4; where the two disagree, this file wins.  Every claim
here has been exercised on a real host during the Phase 2 audit (see
[`reports/security-hardening-report.md`](../reports/security-hardening-report.md) for the evidence
and the defect history).

## Trust boundaries

| Boundary | Inside | Outside |
|---|---|---|
| Control plane | `self serve` API, SQLite state, egress gateway, metrics | the operator, the host kernel |
| Workspace | payload processes, `/workspace` project tree, overlay rootfs | host filesystem, other workspaces, host services |
| Egress gateway | policy engine, allowlist, audit log | the public internet (via allowlisted destinations only) |

The API is **trusted-operator** surface: it binds `127.0.0.1` by default and requires a bearer
token.  A caller that can reach the API can create and destroy workspaces; treat the token as a
root-equivalent credential.

## What the sandbox guarantees

Execution isolation:

* **Namespaces**: each execution runs in fresh UTS/IPC/PID and (per workspace) network namespaces,
  with `mount --make-rprivate` semantics inside; `unshare` always carries `--net` — an execution
  with `use_network=false` gets an *empty* network namespace, never the host's (defect S-1, fixed).
* **Privilege**: the payload runs as uid 1000 with `NoNewPrivs=1`; Landlock (ABI v2) restricts file
  access to the workspace root; the entry script is chrooted into the workspace rootfs.
* **cgroup v2**: memory, pids and CPU limits are attached to the *payload* process tree (the entry
  script joins the cgroup from inside the PID namespace) and are enforced — OOM kills at the
  configured memory limit (verified 128 MiB → `oom_killed=true`), `pids.max` returns EAGAIN.
  The cgroup leaf is the only one visible inside the chroot.
* **Mount hygiene**: the cgroup leaf is published into the sandbox root with *private* propagation
  and cleaned at teardown; a regression here (S-16) multiplied shared mounts until the host mount
  table filled up and limits silently stopped being enforced.  20 consecutive executions leave the
  host mount count unchanged (verified).

Workspace isolation:

* Each workspace has its own rootfs (overlay), project tree, cgroup leaf and network namespace.
* Snapshot restore and archive extraction validate every member: symlinks, hardlinks, devices and
  path traversal are rejected outright (defect S-5, fixed — the historical `str.startswith`
  boundary check and link-skipping `extractall` were both exploitable).
* `scripts/recovery/recover.sh` is **orphan-only**: it consults the state database and never
  touches namespaces, cgroups or interfaces that belong to a recorded workspace (defect S-15,
  fixed; covered by `tests/integration/test_recovery.py`).

Network isolation:

* The workspace netns has a single on-link route: its own gateway address.  Everything in
  RFC1918/CGNAT/loopback/link-local (incl. `169.254.169.254`) is blackholed at the routing layer.
* On the host side, per-gateway-interface iptables INPUT rules accept only established flows and
  the gateway port and DROP the rest, so host services (sshd, rpcbind, the metrics exporter) are
  not reachable through the workspace's /32 host route (defect S-2, fixed).
* The egress gateway derives workspace identity from the **TCP source address**, not from any
  request header; a spoofed `X-Self-Workspace` header fails closed and is audited
  (`proxy.identity_mismatch`).  Unknown sources are refused (defects S-3/S-11, fixed).
* The policy canonicalises IP spellings before any decision: numeric evasion forms
  (`2130706433`, `0x7f000001`, `127.1`), IPv4-mapped IPv6 and NAT64 all collapse to one address
  (defect S-4, fixed).  IP literals are never allowlisted; only hostnames from the allowlist are.
* Destination resolution re-checks every resolved address against the deny list, so DNS rebinding
  cannot land on a private address (verified: `localtest.me` resolves to 127.0.0.1 → denied).
* TLS is end-to-end for CONNECT tunnels; the optional intercept mode is **off** by default
  (`trust_intercepted_tls=false` in the documented defaults).

API:

* Bearer token with constant-time comparison; body size cap; strict JSON/argv validation;
  per-IP rate limit (600 req/min) and 30 s connection timeout (defect S-8, addressed).
* The gateway listens on `127.0.0.1` plus per-workspace gateway addresses only.

## What is deliberately not covered

* **DNS inside workspaces (S-9 residual)**: no DNS stub runs on the gateway.  The synthetic
  `resolv.conf` points at the workspace's own gateway address (defect part fixed), but name
  resolution inside a workspace is **not implemented**; egress clients must use the HTTP proxy
  (`HTTP(S)_PROXY`/`ALL_PROXY` are set, `NO_PROXY` is empty).  A workspace that needs DNS must
  resolve through the proxy.
* **Kernel exploits**: SELF is not a VM boundary.  A kernel 0-day escapes every namespace.
* **Side channels**: timing, cache and microarchitectural side channels are out of scope.
* **FD inheritance**: verified at code level only (`close_fds=True` in `subprocess.Popen`); no
  live FD-leak probe was executed during the audit — status NOT TESTED.
* **Metrics endpoint exposure**: the metrics listener binds all interfaces (`0.0.0.0:9464`)
  regardless of `api.bind`; deployments that expose the host must firewall it.  Documented as a
  known limitation, not fixed in this pass.
* **Snapshot/DB forensics**: `var/state/self.db` is not encrypted; anyone who can read the state
  directory sees workspace metadata and audit records.

## Configuration flags with security impact

| Flag | Default | Effect |
|---|---|---|
| `network.allow_all` | `false` | disables the egress allowlist entirely — do not use outside tests |
| `network.allow_private_targets` | `false` | allows RFC1918 destinations through the policy |
| `runtime.landlock` | `true` | payload Landlock restriction; when false, filesystem access is chroot-only |
| `browser.trust_intercepted_tls` | `false` (documented default; check `configs/self.toml`) | accept the browser TLS-inspection certificate |

## Change policy

A change that weakens any guarantee above must land with: a reproduction, a regression test that
fails before the change, and an update to this file.  Security tests never weaken the sandbox to
make a test pass.
