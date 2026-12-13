# Implementation Notes — failure modes found and fixed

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
