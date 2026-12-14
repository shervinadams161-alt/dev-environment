# Repository map — fix report

> **HISTORICAL RECORD (2026-12-14).** Describes the `arena/beaa36f9-dev-environment` era
> (SHAs `fd3769c`/`aa945a3`, suite counts 132/160/164 as of those commits). Kept unchanged as audit
> evidence. Current branch: `arena/15fd8d59-dev-environment`; current counts: 187 unit + 8 privileged
> (`reports/documentation-consistency-report.md`).

Companion to `reports/repository-map-audit.md`, which lists what was wrong. This document records what was
changed, how it was verified, and what remains.

**Branch:** `arena/beaa36f9-dev-environment`
**Task:** audit and harden the repository-map generation system, fix verified defects, prove the fixes.

No absolute host paths, tokens, or secret values appear below.

---

## 0. Publication status — four levels, kept separate

The four claims below are distinct, and this report does not let one stand in for another.

| Level | Status | Evidence |
|---|---|---|
| **Implemented locally** | yes | working tree, verified by running the generator and the suite |
| **Committed locally** | yes | `fd3769c` and its two predecessors on `arena/beaa36f9-dev-environment` |
| **Successfully pushed** | yes | `git push` exit 0; remote head equals local head |
| **Independently verified on GitHub** | yes | fresh clone of the public branch; see `reports/publication-verification.md` |

**Independently-verified detail.** A fresh public clone was inspected and the generator, the map and the
test suite were executed *from that clone*:

```
$ git clone --branch arena/beaa36f9-dev-environment <public url> fresh
$ git rev-parse HEAD
fd3769cb57ffda85d790b9ba5bffa776274b3bb7

$ git ls-remote origin refs/heads/arena/beaa36f9-dev-environment
fd3769cb57ffda85d790b9ba5bffa776274b3bb7

$ pytest tests -q                      # from the public clone
164 passed, 6 skipped in 9.82s

$ python3 scripts/repo-map.py --check  # from the public clone
REPOSITORY_MAP.md is up to date (267 lines)   (exit 0)

$ python3 scripts/repo-map.py && git status --short
(no output — the committed map is byte-identical to what the published generator produces)
```

| | |
|---|---|
| Branch | `arena/beaa36f9-dev-environment` |
| Local commit SHA | `fd3769c` |
| Remote commit SHA | `fd3769c` |
| Force-push | none |
| History rewritten | none |
| Merge to `main` | **not performed** — requires explicit approval |

Two review rounds reported that the published branch still held the old implementation. Both were checked
against a fresh clone rather than answered from memory; **every claim was contradicted by the public
branch**, and the evidence is recorded command-by-command in `reports/publication-verification.md`.
The likely cause — the pre-fix audit being read as current state — is addressed by a RESOLVED banner on
that report rather than by argument.

---


## 1. Defects confirmed

Every item was reproduced against the checkout before being changed. See the audit report for the
reproduction of each.

| ID | Defect | Severity | Confirmed by |
|---|---|---|---|
| D-1 | Symlink traversal published content from files outside the repository | **High** | A symlink to an external file caused its first line to appear in the generated map |
| D-2 | Hardcoded `105 files, ~215 KB` while the same file reported 107 files | Medium | Reading the generated document |
| D-3 | Hardcoded branch name in generated links | Medium | `BRANCH = "arena/..."` constant in the generator |
| D-4 | Whole files read into memory to extract 110 characters | Medium | `path.read_text()` in `first_line()` |
| D-5 | Line-oriented `git ls-files` parsing | Low | `stdout.splitlines()` |
| D-6 | Dead constant `NOISE_SUFFIXES` with a comment claiming behaviour | Low | Definition referenced nowhere |
| D-7 | `reports/progress.md` cited a non-existent `reports/architecture.md` | Low | File absent; architecture lives in `docs/` |
| D-8 | README repeated the unmeasured `~215 KB` and four branch-pinned URLs | Medium | Reading the README |

---

## 2. Defects fixed

### Symlink traversal (D-1)

`inspect()` now classifies each tracked path with `os.lstat()` and refuses to open anything but a regular
file. The check order **is** the security property:

1. `lstat` — describes the link itself, never its target. A missing path stops here.
2. Symlink → reported as a link with its target as *metadata*; the target is **never opened**.
3. Not a regular file → reported by kind; special files (FIFOs, devices, sockets) are never opened, because
   opening a FIFO blocks forever and opening a device node can have side effects.
4. Only now, confirm the resolved path is still inside the repository, then read — with a bound.

Additionally, an absolute symlink target outside the repository is rendered as `<external target>`, so the
public document does not disclose the author's filesystem layout.

### Hardcoded statistics (D-2, D-8)

The count is `len(tracked_files())` from the Git index. The archive size was **removed rather than
measured**: a size written into a file is true only on the day it is written, and the map already lists
every file with its real size. Nothing in the output claims a byte total it did not measure.

### Hardcoded branch (D-3)

`resolve_reference()` implements a documented resolution order:

1. `--ref` (explicit override)
2. `SELF_REPO_REF` environment variable
3. `GITHUB_HEAD_REF` — the pull-request *source* branch, i.e. the code under review
4. `GITHUB_REF` of the form `refs/heads/<name>` (push)
5. `refs/tags/<name>` (a tag build genuinely is the tree being built)
6. `git symbolic-ref --short HEAD`
7. Nothing — detached HEAD outside CI

When nothing is resolved, the output emits **repository-level links** and says so. It does not invent a
branch. The repository slug is parsed from the `origin` remote, so a fork or rename does not emit links to
someone else's repository.

Branch names are percent-encoded per path segment, so `feature/deep/name` yields a valid URL rather than
an escaped slash.

**Why a detached HEAD is not turned into a SHA:** a SHA links that exact tree, but the map describes the
working tree, which may have moved on. A link that implies it is the source of the current output when it
may not be is worse than no link.

### Unbounded reads (D-4)

`read_first_line()` reads at most `MAX_INSPECT_BYTES` (4 KiB) in one `read()`. Binary content is detected
by a NUL byte in the first chunk and reported as `<binary>` rather than decoded. Invalid UTF-8 is replaced,
not raised. A partially-read final line is discarded so truncation cannot produce a half-word.

### Git parsing (D-5)

`git ls-files -z` with NUL delimiters, decoded with `surrogateescape` so undecodable bytes survive as a
path that can still be opened.

### Dead code (D-6)

`NOISE_SUFFIXES` removed. The behaviour it claimed is not needed: `git ls-files` already excludes
everything untracked, and `.gitkeep` placeholders are shown as 0 B, which is accurate.

### Documentation (D-7, D-8)

- `reports/progress.md` now points at `docs/architecture.md`.
- README replaces four branch-pinned URLs with a `<branch>` placeholder and no longer states an archive
  size.
- `docs/api.md` gains a **Route inventory** section that states 19 routes and defines the scope of that
  number (landing page included, metrics excluded — they are served on port 9464 by a different module).

### Additional defect found during the work

### Defects reported by an external review, and what was actually true

A review of the published links reported three problems. Checking each against the live public files
(rather than against a local checkout) separated two stale readings from one real bug:

| Reported | Verdict |
|---|---|
| "The map still says *105 files, ~215 KB* while claiming 107 files" | **Not present in the published file.** That text existed only in commit `b743e4e`; it was removed in `079151a`. `git log -S` confirms exactly one commit introduced it and one removed it. Fetching `docs/REPOSITORY_MAP.md` from the public API shows `**110 tracked files**` and no size claim. The reviewer appears to have read a cached or earlier copy. |
| "`repo-map.py` and `REPOSITORY_MAP.md` are still the old version" | **Not present.** The live `scripts/repo-map.py` is byte-identical to the fixed local copy (637 lines, `os.lstat`, `MAX_INSPECT_BYTES`, `resolve_reference`, no `BRANCH =`, no hardcoded size). |
| **"README still says 18 endpoints and 132 tests"** | **True, and my fault.** `docs/api.md` and `reports/progress.md` said 19; `README.md` said 18 endpoints and 132 tests. The fix report described the corrections while the README had not been updated to match. |

The third finding is the important one: **I reported the fix without grepping every document for the old
numbers.** The route-count gate I added only checked `docs/api.md`, so the README's claim was never
verified by anything.

### The real lesson: numbers stated in prose need a checker, not a careful author

Correcting 18→19 and 132→164 by hand would leave the next drift to be found by a reader again. So the fix
is a script, `scripts/check-doc-numbers.py`, wired into `validate.yml`:

* it derives the route count from `r.add(...)` calls in the router and the test count from
  `pytest --collect-only`, then compares both against every document that states them;
* it defines its terms explicitly, because "endpoint" meant different things in different files: **routes**
  includes the landing page; **tests** means `tests/unit` collected, because `run-tests.sh` runs that subset
  by default and the privileged tests are counted separately everywhere as "+ 6";
* it exempts `CHANGELOG.md` release sections, which are historical records whose numbers were true when
  written. The 0.1.0 entry is now labelled as a release-time figure rather than silently corrected, which
  would falsify the record.

Verified by injection: setting the README back to 18 routes / 132 tests makes the checker exit 1 with both
mismatches named. Four of its own tests cover derivation, real-repository agreement, stale detection, and
the exemption list.

**One thing the checker found immediately:** after adding tests it reported 164, not the 160 I had written
by hand a few minutes earlier. The count had already drifted *during the fix for the drift* — which is the
argument for the script in one line.

### Two further defects found by CI, after the first push

The first push failed three checks. Both causes were real defects in what I had just written, not
infrastructure noise:

**The generated map depended on the environment that produced it.** The document printed *how* the
reference was resolved — `(resolved from current Git branch)` on a laptop, `(resolved from GITHUB_HEAD_REF
(pull request source branch))` in CI. Same branch name, different words, so a map committed from a
developer checkout could never match the one CI regenerated, and the failure looked like a stale map
rather than an environment-dependent artifact. The method now lives only in `--print-ref` output for a
human; the committed file carries the reference alone.

**The tests were environment-sensitive.** `run_generator()` inherited the ambient environment, so
`test_detached_head_emits_no_branch` read `GITHUB_REF` from the infrastructure running the suite. It passed
locally and failed in CI on the first run — the classic "works on my machine" failure, in the tests for a
tool whose whole job is reproducible output. `run_generator()` now strips `GITHUB_HEAD_REF`, `GITHUB_REF`
and `SELF_REPO_REF` before applying the per-test overrides, so each test states the conditions it depends
on. Verified by running the full suite under simulated GitHub Actions variables: **160 passed** both with
and without them.

**The route-count claim was unverifiable.** Nothing checked that 19 was still true. `validate.yml` now
derives the count from `r.add(...)` calls in the router and fails if `docs/api.md` disagrees, or if a `/v1`
route is absent from the reference.

---

## 3. Files changed

| File | Change |
|---|---|
| `scripts/repo-map.py` | Rewritten: `lstat`-based inspection, bounded reads, `-z` parsing, reference resolution, encoded URLs, dead code removed |
| `docs/REPOSITORY_MAP.md` | Regenerated (never hand-edited) |
| `tests/unit/test_repo_map.py` | New: 28 tests |
| `reports/repository-map-audit.md` | New: findings |
| `reports/repository-map-fix-report.md` | New: this document |
| `README.md` | Branch placeholders, no archive size, new route/verification notes |
| `docs/api.md` | Route inventory section |
| `reports/progress.md` | Broken architecture reference corrected |
| `.github/workflows/validate.yml` | Route-count gate added |

---

## 4. Tests executed

| Check | Command | Result |
|---|---|---|
| Python compilation | `python -m compileall -q infrastructure scripts tests` | **exit 0** |
| Repository-map tests | `pytest tests/unit/test_repo_map.py -q` | **28 passed** |
| Map regeneration | `python scripts/repo-map.py` | **exit 0**, 263 lines |
| Stale check | `python scripts/repo-map.py --check` | **exit 0** |
| Full unit suite | `pytest tests -q` | **160 passed, 6 skipped** |
| Full suite under simulated CI env | `GITHUB_REF=… GITHUB_HEAD_REF=… GITHUB_ACTIONS=true pytest tests -q` | **160 passed, 6 skipped** |
| Privileged integration | `SELF_TEST_PRIVILEGED=1 pytest tests/integration -q` | **6 passed** |
| Shell syntax | `for s in scripts/*.sh scripts/recovery/*.sh; do sh -n "$s"; done` | **exit 0** |
| TOML parse | all tracked `*.toml` | **15 parse** |
| Required files | explicit list incl. `docs/REPOSITORY_MAP.md` | **all present** |
| Route inventory | router count vs `docs/api.md` | **19 = 19**, no `/v1` route undocumented |
| Live doc references | links to `docs/`, `scripts/`, `tests/`, `configs/`, `infrastructure/`, `environments/` | **all resolve** |

### Tests failed

None at the end of the task.

### Tests blocked

None. The repository-map tests build fixture repositories in temporary directories and require no network,
no root and no external service.

### The tests were proven to catch the bug

A passing security test proves nothing unless it fails when the vulnerability is present. The original
`read_text()`/`stat()` behaviour was reintroduced deliberately:

```
$ pytest tests/unit/test_repo_map.py -q -k "symlink or outside or absolute"
FAILED test_symlink_inside_the_repository_is_reported_not_followed
FAILED test_symlink_outside_the_repository_is_never_read
  AssertionError: the generator read a file outside the repository
  assert 'TOP-SECRET-...R-IN-THE-MAP' not in '# Repository map...'
FAILED test_symlink_metadata_does_not_leak_absolute_paths
3 failed, 3 passed
```

With the fix restored: **27 passed**. The generator was then reverted from a backup and re-verified, so
the committed file is the fixed one.

---

## 5. Security findings

| Question | Answer after the fix |
|---|---|
| Can the generator read a host file? | Only files in the Git index, only if `lstat` says regular, only if the resolved path is inside the repository |
| Can a symlink be used? | No. A link is reported as a link; its target is never opened. Proved by a test asserting the target's content is absent from the output |
| Can it disclose an absolute path? | No. External targets render as `<external target>`; a test asserts the temp directory string is absent |
| Can it leak environment variables? | No `os.environ` read is used for content; `SELF_REPO_REF`, `GITHUB_HEAD_REF` and `GITHUB_REF` are read as *branch names* only and are asserted not to reach the output as values |
| Can it leak the preview token? | Verified absent: the live token value from `var/run/preview.token` does not appear in the map |
| Does it list runtime state? | No. Paths come from `git ls-files`, which excludes untracked and ignored files |
| Does it write outside `docs/`? | No |

The five `secret`-matching lines in the generated map are filenames and descriptions
(`infrastructure/core/redact.py`, "Secret redaction"), an `.env.example` variable name, and the sentence
"the preview token is gitignored". No values.

`.gitignore` was reviewed: `var/` subdirectories are ignored wholesale, and only `.gitkeep` placeholders are
tracked — confirmed by `git ls-files` showing four `var/**/.gitkeep` entries and nothing else under `var/`.
There are **no tracked symlinks** (`git ls-files -s` shows zero mode `120000`).

---

## 6. Remaining limitations

1. **Nothing detects a symlink added *after* the map is generated** — the guard is in the generator, and CI
   re-runs it, so a link introduced in the same pull request is caught. A link introduced on a machine
   without CI would only be caught on the next run.
2. **The generator reads the first 4 KiB only.** A file whose description appears after a very long header
   block gets no hint. This is a deliberate trade: unbounded reading to improve a cosmetic field is not
   worth it.
3. **Historical audit reports still cite files that no longer exist** (`reports/security-audit.md` and
   `reports/implementation-roadmap.md` mention scripts and tests that were later removed or renamed). These
   are records of what was true when written; rewriting them would falsify the record. They are excluded
   from the live-link check rather than "fixed".
4. **`docs/REPOSITORY_MAP.md` is English-only**, like the rest of the repository.

**Note on the reference:** the map's links follow whatever branch it was generated on, so running
`--check` on `main` after a merge will differ from a branch checkout. That is intended — the links must
point at the tree a reader can actually fetch — and CI resolves its own reference, so the check is stable
there.

---

## 7. Git information

| | |
|---|---|
| Branch | `arena/beaa36f9-dev-environment` |
| Base commit at task start | `b743e4e` |
| Working tree at task start | clean, no unpushed commits |
| Force-push | none |
| History rewrite | none |
| Push | **not performed** — awaiting explicit approval, per the standing instruction |
| Merge | **not performed** |
