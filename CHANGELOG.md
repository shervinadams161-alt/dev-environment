# Changelog

All notable changes to this repository. Dates are UTC.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versioning follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- `SECURITY.md` with an explicit threat model: table of threats *defended* (each with the test that
  proves it) and threats *out of scope* (kernel escape, side channels, compromised control plane).
- `CONTRIBUTING.md`, `CHANGELOG.md`, `LICENSE` (MIT), `.editorconfig`, `.env.example`.
- `scripts/bootstrap.sh` — read-only host inspection. Answers "can SELF run here, and if not, which
  capability is missing and why" **before** anything installs. Separate from `install.sh` on purpose:
  what is possible and what was done to the machine are different claims.
- `GET /` landing page: version, uptime, backend, auth state and every registered endpoint, generated
  from the live router so it cannot drift.

### Fixed
- **CI: removed the `dependency-review` job.** It failed on the first real run with *"Dependency review
  is not supported on this repository"* — a message about repository settings, not about this code, which
  made the whole check list look broken for no reason. It is also meaningless here: the control plane has
  no runtime dependencies, so there is nothing to review. The invariant it was meant to protect is
  covered by `dependency-surface`, which fails if `requirements.txt` stops being empty. That is the
  stronger check: it guards the property instead of scanning a list that should stay empty.
- **CI: actions moved to Node 24.** `checkout@v4` and `upload-artifact@v4` target Node 20, which GitHub
  has deprecated and was forcing onto Node 24 with a warning on every job. Now `checkout@v5`,
  `setup-python@v5`, `upload-artifact@v5`.
- **Every removed workspace leaked its cgroup.** The runner bind-mounts the workspace cgroup into the
  rootfs at `root/self-cgroup`, and a mounted cgroup cannot be removed (`rmdir` → `EBUSY`). `remove()`
  destroyed the cgroup before anything unmounted it, so the mount always outlived the removal and each
  deleted workspace left a stale `self-ws-*` directory. The only symptom was a WARNING phrased as
  "removal deferred", which implied the kernel would finish later — it never does. Reported by
  `scripts/recovery/recover.sh` finding debris after *ordinary* use. Fixed by releasing mounts under the
  workspace root before destroying the cgroup, in both `stop()` and `remove()`.
- **Resource limits were configured but never applied.** A 256 MiB workspace could allocate 400 MB;
  `memory.peak` stayed at 0. The control plane attached the `unshare` wrapper pid instead of the
  payload, and `/sys` is not mounted inside the sandbox so the cgroup was unreachable from within.
  The entry script now writes its own `$$` to `cgroup.procs`, and the runner bind-mounts only that
  workspace's cgroup leaf. Verified: 400 MB is OOM-killed, `memory.events` shows `oom_kill 4`.
- `log_event()` could crash the operation it was describing: `manager.create()` logged `name=`, which
  collides with `LogRecord.name` and raises `KeyError`. Reserved attributes are now namespaced.
- `Settings.to_dict()` used `vars()` on `slots=True` dataclasses → `TypeError`; `GET /v1/config` was 500.
- `argparse.REMAINDER` swallowed `exec`'s own flags (`--timeout 2` became part of the command).
- `--token`/`--url` were rejected after a nested subcommand (`self workspaces list --token T`).
- `ResourceExhaustedError` mapped to 500 instead of 429.
- `collect_audit` compared ISO-8601 `'T'` timestamps against SQLite's space-separated `datetime('now')`;
  since `'T' > ' '`, the "last hour" gauge silently counted events ever.
- `Metric.render()` popped the `TYPE` line for sample-less families, emitting invalid exposition text.
- Log aggregation looked for `var/logs/exec/*.log`; the executor writes `var/logs/<ws>/ex-<id>.log`.
- `configure_logging()` existed with rotation but nothing ever called it.
- Browser artifact archiving silently no-opped: sandbox paths were copied on the host.

### Security
- Chromium does not read `SSL_CERT_FILE`/`NODE_EXTRA_CA_CERTS` and its NSS store cannot be provisioned
  without apt. Relaxing verification is now an explicit, logged, per-run opt-in
  (`browser.trust_intercepted_tls`, default `false`), not a silent default.

## [0.1.0] - 2026-12-13

### Added
- Foundation: typed config, structured JSONL logging, redaction, host capability probing.
- Workspace manager: create/list/start/stop/remove, snapshots, SQLite state, cgroup limits.
- Execution runtime: mount/pid/net/uts/ipc namespaces, cgroup v2, Landlock, timeouts, bounded output.
- Controlled internet: per-workspace netns, blackhole routes, allowlisting egress proxy, audit.
- 13 declarative toolchain profiles under `environments/`.
- Isolated Chromium automation: npm-provisioned, screenshot/HTML/console capture, artifact archiving.
- Monitoring: Prometheus exposition (9464), OTel-model spans, log aggregation, capability health checks.
- Unified API (8420) with bearer auth, structured errors, and the `self` CLI.
- 132 collected tests (112 functions incl. parametrisation) + 6 privileged integration tests.
  *(This is the count at the 0.1.0 release. See `reports/progress.md` for the current figure.)*
