# Contributing

## Before you change anything

```sh
scripts/bootstrap.sh      # what can this host actually do?
scripts/run-tests.sh      # baseline green
```

Read `reports/progress.md` and `reports/implementation-notes.md`. The notes are a failure catalogue:
most entries describe a bug that looked like success until someone measured it. Do not repeat them.

## Rules

1. **Prove behaviour, not installation.** A component is not done because it installed or because the
   config file looks right. It is done when you ran it and read the output. See § N-15 for what happens
   when this rule is skipped.
2. **Never claim more than you verified.** `reports/progress.md` has explicit status values:
   NOT STARTED / IN PROGRESS / BLOCKED / IMPLEMENTED / TESTED / VERIFIED. Pick the honest one.
3. **Config is data.** New settings go in `core/config.py` as typed fields with defaults and validation.
   No module outside `config.py` reads `os.environ`.
4. **argv, never shell strings.** Anything that executes must take a list. `shell=True` is a review
   blocker.
5. **No silent failure.** If a capability cannot be applied (a limit, a mount, a bind), log the
   consequence by name: *"resource limits will NOT be enforced"*. Silence is the bug.
6. **No new runtime dependency** unless it is pinned, justified in the PR, and available from the
   reachable ecosystems. The control plane is stdlib-only on purpose.

## Style

- 4 spaces, LF, UTF-8 (`.editorconfig`). Type annotations on public functions.
- Docstrings explain **why**, not what. `"""Return the path."""` adds nothing; a module docstring that
  says *which alternative was rejected and why* is worth ten.
- Comments must not lie. If a comment claims streaming and the code buffers, delete the claim.

## Tests

```sh
scripts/run-tests.sh              # unit: must stay green, no root, no network
scripts/run-tests.sh --all        # + privileged integration (cgroups, namespaces)
```

- Unit tests use only `pytest` + stdlib.
- Tests requiring root are marked `privileged` and skipped by default, **with a skip reason**. A green
  default run must never imply root-level verification that did not happen.
- Prefer a behavioural assertion (`allocating 400 MB fails`) over a structural one (`memory.max == 400`).

## Committing

Meaningful messages. State what was verified, not just what changed:

```
fix(execution): resource limits were configured but never applied

Symptom: a 256 MiB workspace allocated 400 MB.
Cause:   the unshare wrapper pid was attached instead of the payload.
Fix:     the entry script writes its own $$ to cgroup.procs.
Verified: 400 MB is OOM-killed; memory.events shows oom_kill 4.
```

Do not force-push. Do not rewrite history. Back up a file before overwriting it.

## Adding a toolchain profile

1. Create `environments/<name>/profile.toml` (copy an existing one).
2. Every toolchain entry needs a `verify` command that fails when the tool is missing.
3. Run `self doctor` — `check_profiles` counts manifests.
4. Add the profile to `configs/egress-allowlist.toml` if it needs extra hosts.
5. Record whether it is INSTALLED, TESTED or BLOCKED in `reports/progress.md`, with the reason.
