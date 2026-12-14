# SELF Development Environment

Isolated, reproducible, auditable execution infrastructure for autonomous AI coding agents.

This repository is **the environment**, not the agent. It provides the workspaces, sandboxing,
controlled networking, toolchains, browser automation, storage, monitoring and API that a coding
agent runs on top of.

---

## What this actually is

A control plane that gives an AI agent a place to work where a mistake is contained:

| Capability | How it works | Status |
|---|---|---|
| Independent workspaces | namespaces (mount/pid/net/uts/ipc) + overlayfs + per-workspace rootfs | **verified** |
| Resource limits | cgroup v2: memory, pids, CPU quota, OOM accounting | **verified** |
| Filesystem boundaries | chroot + Landlock ABI v2 + synthetic `/proc`, no host `/sys` | **verified** |
| Command execution | argv arrays, timeouts, bounded output, audit trail | **verified** |
| Controlled internet | per-workspace netns, one blackhole gateway, allowlisting proxy | **verified** |
| Toolchains | 13 declarative profiles in `environments/` | **verified** (see limits) |
| Browser automation | Chromium in-sandbox, screenshot/HTML/console capture | **verified** |
| Persistent storage | SQLite (WAL) + workspace volumes + snapshots | **verified** |
| Monitoring | Prometheus exposition, OTel-model spans, log aggregation, health checks | **verified** |
| Internal API | 19 routes (18 under `/v1` + the landing page), bearer auth, structured errors | **verified** |

"Verified" means executed on this host and the output read. It does **not** mean production-grade at
scale — see [Known limitations](#known-limitations).

---

## Quick start

```sh
git clone https://github.com/shervinadams161-alt/dev-environment
cd dev-environment

scripts/bootstrap.sh            # inspect the host, report what is and is not possible
scripts/install.sh --dev        # create .venv, install test requirements
scripts/run-tests.sh            # 187 tests (0 skipped): no root, no network
scripts/run-tests.sh --all      # + 8 privileged integration tests (needs sudo; skipped by default)

.venv/bin/self serve            # API on 8420, metrics on 9464, egress gateway on 8888
.venv/bin/self doctor           # one-shot health report
scripts/recovery/recover.sh     # diagnose and repair after a crash or reboot
```

Then:

```sh
self workspaces create demo --profile python --memory-mb 512
self exec ws-… -- python3 -m pytest -q
self browser --workspace ws-… https://example.com
self logs --level ERROR
```

Full detail: [`docs/`](docs/) · API: [`docs/api.md`](docs/api.md) · Ops: [`docs/operations.md`](docs/operations.md)

---

## Why not Docker

The environment has **no `/dev/kvm`, no container runtime, and no reachable apt mirror**. Docker is
also the wrong answer for untrusted AI code in principle: it shares the host kernel, so a kernel bug is
an escape, and a container escape from an agent that is *supposed* to be sandboxed is the whole ball
game.

The correct answer for untrusted code is a microVM (Firecracker) or a user-space kernel (gVisor).
**Neither is installable here.** So this build uses the strongest primitives the kernel actually gives
us, and says so plainly:

```
namespaces  →  separate mount/pid/net/uts/ipc view per workspace
cgroup v2   →  hard memory, pids and CPU limits with OOM kill accounting
Landlock    →  filesystem access rules enforced by the kernel's LSM
netns+route →  the sandbox has no route except one allowlisting proxy
NoNewPrivs  →  setuid escalation blocked inside the sandbox
```

This is **weaker than a VM against a kernel exploit** and stronger than a container against the things
agents actually do by accident. That trade-off is documented in
[`reports/security-audit.md`](reports/security-audit.md), not hidden.

---

## Structure

```
infrastructure/
  core/               config, logging, errors, redaction, environment probing
  workspace_manager/  lifecycle, state, CPU/memory assignment
  execution_runtime/  namespaces, cgroups, Landlock, process supervision
  networking/         netns, egress policy, allowlisting proxy, DNS stub
  orchestration/      toolchain profiles, installer
  storage/            SQLite (WAL), audit log, snapshots
  monitoring/         metrics, tracing, log aggregation, health
  security/           Landlock helper
  api/                HTTP API + `self` CLI
environments/         13 declarative toolchain profiles
configs/              typed configuration + per-profile egress allowlists
tests/                unit (no root) and integration (privileged, opt-in)
reports/              audits, implementation notes, progress
docs/                 architecture, API, operations
scripts/              bootstrap (read-only inspection), install, test, recovery/
.github/workflows/    validate, security, test
```

---

## Reading this repository with an AI

Everything below is public and needs no authentication.

**Give an AI agent one link.** [`docs/REPOSITORY_MAP.md`](docs/REPOSITORY_MAP.md) is a generated index:
every tracked file with its size and first line, grouped in the order an agent should read them. It
starts with *"read the status ledger before the implementation"*, because a reader who starts with the
code will conclude this project is more finished than it is.

Every URL uses a **placeholder for the reference** rather than a branch name written into this file. A
hardcoded branch goes stale the moment it is merged or renamed, and a README that quietly points at a
deleted branch is worse than one that asks you to fill in two characters:

| Purpose | URL |
|---|---|
| Whole tree, one request | `https://codeload.github.com/shervinadams161-alt/dev-environment/tar.gz/refs/heads/<branch>` |
| One file, raw | `https://api.github.com/repos/shervinadams161-alt/dev-environment/contents/<path>?ref=<branch>` with header `Accept: application/vnd.github.raw` |
| Directory listing | `https://api.github.com/repos/shervinadams161-alt/dev-environment/contents/<dir>?ref=<branch>` |
| Browse | `https://github.com/shervinadams161-alt/dev-environment/tree/<branch>` |

Substitute `main` once the pull request is merged; before that, the branch under review.

Three practical notes:

- Unauthenticated GitHub API calls are capped at **60 per hour per IP**, so prefer the tarball for a full
  read — it is one request for every file.
- No archive size is stated here. A size written into a file is true only on the day it is written, and
  `docs/REPOSITORY_MAP.md` already lists every file with its real size, measured from the Git index.
- `scripts/repo-map.py` generates the map from `git ls-files` and resolves the branch it links to from
  the current checkout or the CI environment; it emits repository-level links rather than inventing a
  branch when it cannot tell (see `--print-ref`). CI runs `--check`, so the committed map cannot drift.

---

## Continuous integration

Three workflows, nine jobs (ten check rows, because the unit-test job runs a 3.11/3.12 matrix).
Every check was executed locally before being committed, and the workflows have since run on GitHub:
on pull request **#2** (this branch) every check passes on head `4541594` — runs `49273967490`
(security), `49273967496` (validate), `49273967568` (test) — **all gates pass** (unit tests on
Python 3.11 and 3.12, privileged integration tests on a real kernel, structure, secrets, sandbox
defaults).  Earlier pushes of the same branch failed the `repository structure and config` gate
twice on a stale `docs/REPOSITORY_MAP.md`; both failures are part of the record and are discussed
in `reports/documentation-consistency-report.md`.

| Workflow | Gates |
|---|---|
| `validate.yml` | every module compiles and imports, TOML parses, all required files present, **every path referenced in the docs actually exists**, shell scripts pass `sh -n`, no CRLF, no committed secrets or runtime state |
| `security.yml` | high-confidence secret patterns across full history; **only one module may spawn `sudo`**; runtime dependency surface must stay empty; committed config must keep loopback bind and no `allow_all`; no private/link-local literals in the egress allowlist |
| `test.yml` | unit tests on Python 3.11 and 3.12; privileged integration on a runner where cgroups are real, **failing if every privileged test skips**; config validation; every toolchain profile declares a `verify` command |

The `security.yml` "only one module may spawn `sudo`" check is structural rather than a grep, because a
grep for the word produced two false positives — a docstring and a deny-list that *forbids* `sudo`. It
caught a real duplicate: the execution backend was hand-building `["sudo", "-n", "--"]` instead of using
the audited chokepoint, silently skipping its availability precheck.

---

## Design rules this repository follows

1. **Inspect before installing.** No package was installed before the host was audited.
2. **Prove behaviour, not installation.** Every claim in `reports/` says how it was established.
   Several serious bugs were found exactly this way — including resource limits that were *configured*
   and *not applied* for most of the build (`reports/implementation-notes.md` § N-15).
3. **Config is data.** One typed settings tree; no module outside `core/config.py` reads the environment.
4. **argv, never shell strings.** The exec API takes an array. A `command` string would invite
   `shell=True` somewhere below and turn the isolation layer into decoration.
5. **Fail loudly.** Silent success is the failure mode that hurts: an unenforced limit, a swallowed
   exception, a log call that crashes the operation it describes.
6. **No claim without evidence.** `reports/progress.md` marks each item NOT STARTED / IN PROGRESS /
   BLOCKED / IMPLEMENTED / TESTED / VERIFIED.

---

## Known limitations

Stated here rather than discovered by you in production:

1. **Namespace isolation, not a VM.** No KVM, no container runtime → no Firecracker/gVisor. A kernel
   bug is an escape.
2. **No external database servers.** PostgreSQL, Redis, Qdrant, MinIO are not running (no apt, no
   container runtime). Storage is SQLite. Config flags exist; they are not claimed as done.
3. **2 vCPU / 3.85 GiB / no swap.** Concurrency defaults to 1 workspace. This is a real ceiling.
4. **Browser shares the sandbox trust domain.** A hostile page runs with the code's privileges.
5. **Very large pages cannot be captured.** `pypi.org/simple` is 49.8 MB of HTML and kills the
   renderer; measured, not guessed.
6. **Metrics and traces have correct formats but no collectors.** No Prometheus/Grafana/OTel server.
7. **No RBAC.** One bearer token, all-or-nothing.
8. **GitHub's asset CDN is blocked by the provider**, so `github.com` renders unstyled.

---

## Security

See [`SECURITY.md`](SECURITY.md). Report vulnerabilities privately; do not open a public issue.

Never run this on a host you do not control, and never bind the API to a public interface without
`SELF_API_TOKEN` — the server refuses to do so, which is deliberate.

## License

MIT — see [`LICENSE`](LICENSE).
