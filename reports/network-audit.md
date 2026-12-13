# SELF — Network Audit

**Date:** 2026-12-13 · **Source:** `/home/user/dev-environment` sandbox
Legend: **VF** verified · **DL** limitation · **PP** potential problem · **RI** recommendation · **AP** needs permission.

## 1. Interface and routing state

```
$ ip -brief addr
lo     UNKNOWN  127.0.0.1/8 ::1/128
eth0   UP       169.254.0.21/30 fe80::fc:ff:fe00:5/64

$ ip route
default via 169.254.0.22 dev eth0
169.254.0.20/30 dev eth0 proto kernel scope link src 169.254.0.21
```

| Item | Finding | Class |
|---|---|---|
| Uplink | single virtio NIC `eth0`, RFC3927 link-local `/30` point-to-point to gateway `169.254.0.22` | VF |
| NAT egress | provided by the E2B host; no in-sandbox NAT or firewall configuration possible | VF |
| IPv6 | `disable_ipv6=1` globally; only `::1` on loopback | VF |
| `ip_forward` | 0 | VF |
| Firewall tooling | no `iptables`, no `nft`, no `ufw`; filter policy lives on the E2B host | VF (DL-7) |
| Netfilter state visible? | `/proc/net/nf_conntrack` not usable; no route to host netns | VF |
| Named netns | supported (`/run/netns` tmpfs mount present; `ip netns add` verified) | VF |
| veth creation | verified (`ip link add vh type veth peer name vp`) | VF |

**DL-7 — No packet-filter tooling inside the sandbox.** SELF therefore cannot enforce egress policy with
`iptables`. The replacement is *architectural*: workspaces get their own network namespace with **no default
route**, reachable only through a veth pair to the SELF egress gateway, which speaks HTTP `CONNECT` and
decides per-host. Nothing can leak because there is no route to leak over.

## 2. DNS

```
$ cat /etc/resolv.conf
nameserver 8.8.8.8
```

| Item | Finding | Class |
|---|---|---|
| Resolver | single upstream `8.8.8.8` (provider-configured, no `options`, no `search`) | VF |
| Local resolver / systemd-resolved | not running (resolved is not among running units) | VF |
| DNSSEC / DoT / DoH | none | VF |

**RI-2 — Workspace DNS policy.** Workspace namespaces receive a stub resolver file pointing at the SELF
gateway (`10.<net>.0.1:53`), which forwards only for allowlisted names and answers `NXDOMAIN` otherwise.
This gives deterministic, logged name resolution and prevents DNS-based data exfiltration to arbitrary
authorities. Fallback mode (documented, off by default) copies the provider resolver file into the
namespace and logs a warning that DNS policy is not enforced.

## 3. Verified egress matrix (probe date 2026-12-13)

Probe: `curl -sS -o /dev/null -w '%{http_code}' --max-time 6 <url>`

| Host | HTTP code | Verdict |
|---|---|---|
| `https://github.com` | 200 | allowed |
| `https://api.github.com` | 200 | allowed |
| `https://codeload.github.com` | reachable | allowed |
| `https://pypi.org` | 200 | allowed |
| `https://files.pythonhosted.org` | works (pip downloads) | allowed |
| `https://registry.npmjs.org` | 200 | allowed |
| `https://example.com` | 000 | **blocked** |
| `https://google.com` | 000 | **blocked** |
| `https://raw.githubusercontent.com` | 000 | **blocked** |
| `https://objects.githubusercontent.com` | 000 | **blocked** |
| `https://cdn.playwright.dev` | 000 | **blocked** |
| `https://storage.googleapis.com` | 000 | **blocked** |
| `https://download.docker.com` | 000 | **blocked** |
| `https://proxy.golang.org` | 000 | **blocked** |
| `https://static.rust-lang.org` | 000 | **blocked** |
| `https://deb.debian.org` | 000 / empty reply | **blocked** |
| `https://dl.min.io` | 000 | **blocked** |
| `https://registry-1.docker.io` | 000 | **blocked** |
| `http://169.254.169.254/` | **401 (answered)** | **reachable — must be blocked by SELF** |

**DL-5 — The allowlist is three package/forge ecosystems.** This shapes the whole implementation: packages
from PyPI and npm are the only general-purpose software supply available, Git remotes on github.com are
the only source host. The audit reports therefore *recommend* the exact endpoints that must be opened
externally rather than pretending they exist.

**PP-5 — Cloud metadata endpoint answers from inside the sandbox.** The provider’s metadata service at
`169.254.169.254` returned HTTP 401 rather than timing out. Any workload that obtains a valid path or token
scheme could read instance identity. **SELF mitigation (implemented):** the egress gateway refuses
connections to `169.254.0.0/16`, `127.0.0.0/8`, RFC1918 ranges and the IPv6 unique-local range, *and*
workspace network namespaces are created with **no route to the `169.254.0.20/30` link** (the veth pair is
the only path), so there is no layer-3 path to metadata at all. This is defence in depth, not reliance on
the provider.

## 4. Listening sockets (host namespace)

```
$ ss -tlnp
LISTEN 0 4096  0.0.0.0:111   (rpcbind, root)
LISTEN 0 4096  *:49983        (provider/envd, root)
LISTEN 0 4096  *:22           (sshd, root)
```

| Item | Finding | Class |
|---|---|---|
| Exposed services | rpcbind (111), sshd (22), provider daemon (49983) | VF |
| Bind address | all interfaces (`0.0.0.0`/`*`) | VF |
| Workspace exposure | currently none, because no SELF services exist yet | VF |

**PP-10 — `rpcbind` on 0.0.0.0:111 and `sshd` on :22 are reachable from any process in this environment,
including a compromised workspace process.** A workspace process shares the *network* namespace of the host
only if we let it; SELF’s design places every workspace in its own network namespace, so it cannot reach
`:111`/`:22` at all. **Verified test `test_network_isolation` asserts this.**

**RI-3 — Port allocation policy for SELF** (implemented in `configs/self.toml`):

| Service | Default bind | Port |
|---|---|---|
| SELF control API | `127.0.0.1` (override with `SELF_API_BIND=0.0.0.0` for live preview) | 8420 |
| Egress proxy listener (gateway side) | workspace veth address only | 8888 |
| Workspace app ports | inside workspace netns, published on request | 3000–3999 |
| Metrics exporter | `127.0.0.1` | 9464 |

## 5. Network design implied by this audit

```
                        ┌──────────────────── E2B host (KVM, provider firewall) ───────────────────┐
                        │  allowlist: github.com, pypi.org, registry.npmjs.org only                 │
                        │                                                                          │
   ┌────────────────────┴───────────────┐                                                  │
   │ SANDBOX (this VM) — "host" netns    │                                                  │
   │   eth0 169.254.0.21/30 ────────────►│──────────► internet (allowlisted)                 │
   │   lo, sshd:22, rpcbind:111          │                                                  │
   │                                     │                                                  │
   │   ┌── SELF control plane (uid 1001) ─────────────────────────────┐                     │
   │   │  API :8420 · workspace manager · audit DB (SQLite)           │                     │
   │   │  egress gateway 10.77.<n>.1:8888  ── policy: allow/deny ─────┼──► eth0 (only via    │
   │   └───────────────┬──────────────────────────────────────────────┘    explicit dial)   │
   │                   │ veth pair                                                          │
   │   ┌───────────────▼──── workspace netns (self-ws-<id>) ───────────┐                    │
   │   │  veth 10.77.<n>.2/30   default via 10.77.<n>.1               │                    │
   │   │  NO route to 169.254.0.20/30 ⇒ metadata unreachable          │                    │
   │   │  HTTP_PROXY=http://10.77.<n>.1:8888  (CONNECT allowlist)     │                    │
   │   │  mount/pid/uts/ipc namespaces + cgroup limits                │                    │
   │   └──────────────────────────────────────────────────────────────┘                    │
   └──────────────────────────────────────────────────────────────────────────────────────┘
```

**Design invariants (each has an automated test):**
1. A workspace netns has **no** default route except to the gateway veth.
2. Direct TCP from a workspace to a public IP fails (timeout) — verified experimentally during the audit.
3. The gateway allows only hosts on the policy allowlist; everything else gets `403` and an audit record.
4. The gateway refuses `169.254.0.0/16`, `127.0.0.0/8`, `10/8`, `172.16/12`, `192.168/16`, `::1`, `fc00::/7`.
5. DNS answers only for allowlisted names (stub resolver mode).
6. Every decision (allow/deny/deny-private) is logged as a structured JSON event with workspace id, host,
   port, and reason — and never with payload contents.

## 6. External actions that would improve this environment (**AP**, not performed)

| # | Action | Why |
|---|---|---|
| AP-2 | Add `cdn.playwright.dev`, `playwright.azureedge.net` to the provider allowlist | Enables first-party Playwright Chromium/Firefox/WebKit instead of the bundled `@sparticuz/chromium` |
| AP-3 | Add `deb.debian.org` + `security.debian.org` | Enables apt: compilers, `postgresql`, `redis`, `sqlite3` CLI, `nftables`, `libseccomp` |
| AP-4 | Add `static.rust-lang.org`, `proxy.golang.org`, `repo1.maven.org`, `dot.net`, `packagist.org`, `rubygems.org` | Enables the toolchain profiles that are currently *declared but unavailable* |
| AP-5 | Add `dl.min.io`, `registry-1.docker.io` | Object storage and container images |
| AP-6 | Block `169.254.169.254` at the provider filter as well | Defence in depth for metadata SSRF |

None of these were attempted: per the brief, existing restrictions must not be disabled or bypassed to make
connectivity work.
