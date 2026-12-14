# Repository map audit

> ## ⚠️ HISTORICAL RECORD — ALL FINDINGS BELOW ARE FIXED
>
> This document is the **audit that preceded the fixes**, kept because it records what was wrong and how
> each defect was demonstrated. It describes commit `b743e4e` and earlier.
>
> **Do not read it as the current state of the code.** Every item in §1 was fixed in `079151a`,
> `aa945a3` and `fd3769c`. Independent verification against a fresh clone of the public branch is in
> `reports/publication-verification.md`, which checks each finding individually and shows the command
> output.
>
> To see the current implementation instead of this list:
>
> ```sh
> grep -n "^BRANCH" scripts/repo-map.py            # no match: the constant is gone
> grep -n "105 files\|215 KB" docs/REPOSITORY_MAP.md  # no match: the literal is gone
> grep -n "def read_first_line" scripts/repo-map.py  # bounded reader replaced first_line()
> python3 scripts/repo-map.py --print-ref            # the reference is resolved, not hardcoded
> ```
>
> A review that quoted eight of these findings as current defects is the reason this banner exists.

**Scope:** `scripts/repo-map.py`, `docs/REPOSITORY_MAP.md`, and their references in `README.md`,
`reports/progress.md`, `docs/*.md`, `SECURITY.md`, `CHANGELOG.md`, and `.github/workflows/`.

**Method:** every finding below was reproduced against the checkout, not inferred from a report. Where a
defect could not be demonstrated, it is listed under *potential* rather than *verified*.

No absolute host paths or secret values appear in this document.

---

## 1. Verified defects

### D-1 — Symlink traversal exposes files outside the repository (security, high)

`first_line()` called `path.read_text()`, and size was taken from `stat()`. Both **follow symlinks**. A
symbolic link committed to the repository — or created in a working tree by any process — would cause the
generator to read the target file and publish its first line into `docs/REPOSITORY_MAP.md`, which is
committed and public.

Reproduced directly:

```
symlink: /repo/SECRETLINK.txt -> /tmp/outside_secret.txt
first_line() returned: 'TOPSECRET-CONTENT-SHOULD-NEVER-APPEAR'
stat().st_size returned the TARGET's size (38), not the link's
```

The archive a reader downloads would then contain a leaked line from an arbitrary host file. `git` tracks
symlinks as ordinary blobs, so nothing in the pipeline prevented this.

### D-2 — Hardcoded tracked-file count and archive size

The generated map's own text said `105 files, ~215 KB` while the same file reported `107 tracked files`
twenty lines later. The numbers were literals in the generator, so both went stale independently of the
tree. The size was never measured at all — it was a guess presented as fact.

### D-3 — Hardcoded branch name

`BRANCH = "arena/beaa36f9-dev-environment"` was a constant. Consequences:

- Every generated link points at a feature branch that will be deleted when the pull request merges, so
  the map would ship links to a dead branch.
- The generator produces the same links from any checkout, including `main`, a tag, or a detached HEAD
  from months ago — it cannot tell where it is.
- Running from CI would still emit the author's local branch.

### D-4 — Unbounded file reads

`first_line()` read each file **in full** into memory to extract at most 110 characters. The largest
tracked file is a few tens of kilobytes today, but nothing in the code bounded this: one committed large
file or generated artifact would be fully loaded. `errors="replace"` meant binary files were also read
whole and then discarded after finding no usable line.

### D-5 — Line-oriented `git ls-files` parsing

`out.stdout.splitlines()` breaks on any path containing a newline, and silently merges or truncates
exotic names. Git supports these names; the parser did not. `-z` (NUL-delimited) output removes the
ambiguity entirely.

### D-6 — Dead constant

`NOISE_SUFFIXES = (".gitkeep",)` was defined and never used, with a comment claiming it marks files an
agent "should be able to skip". No behaviour implemented that claim.

### D-7 — Broken documentation reference

`reports/progress.md:39` cited the non-existent path "reports/architecture.md" (quoted here, not linked).
No such file exists; the architecture document is `docs/architecture.md`. Fixed in Phase 4.

### D-8 — README repeats the unmeasured archive size

`README.md` stated `~215 KB` for the tarball based on one manual observation, with no mechanism keeping it
true. The same table hardcoded the feature branch in four URLs.

---

## 2. Potential defects (not reproduced)

- **Self-reference convergence.** Previously observed and fixed: the map lists itself, so measuring its
  own size made `--check` fail immediately after every write. The current code emits a fixed row instead.
  A regression test now covers it.
- **`OUTPUT.read_text()` in `--check`** follows symlinks if `docs/REPOSITORY_MAP.md` were replaced by a
  link. Low severity (the path is fixed and repository-owned) but hardened for consistency.
- **Categorisation by prefix.** `path.startswith(pattern)` would mis-file a future file such as
  `environmental/notes.md` under `environments/`. Current tree has no such collision; a boundary check
  makes it impossible rather than unlikely.

---

## 3. Security concerns

| Concern | Status after fix |
|---|---|
| Symlink to an external file | never read; reported as a link, target never opened |
| Symlink escaping via `..` | resolved target checked against the repository root before any read |
| Special files (FIFO, device, socket) | never opened; classified by `lstat` mode |
| Missing tracked path | reported as missing; no read attempted |
| Environment variables / secrets | generator reads only tracked paths; no `os.environ`, no credentials |
| Absolute host paths in output | stripped to repository-relative form; asserted by a test |
| Runtime state | not listed: `git ls-files` excludes everything untracked and ignored |

The generator never writes outside `docs/`, never executes a file it inspects, and never sends anything
over the network.

---

## 4. Documentation inconsistencies

| Location | Inconsistency | Correction |
|---|---|---|
| `reports/progress.md:39` | cited a non-existent `reports/` architecture path | now points to `docs/architecture.md` |
| `docs/REPOSITORY_MAP.md` (generated) | `105 files, ~215 KB` vs `107 tracked files` | derives both; size labelled as measured or omitted |
| `README.md` | four URLs pinned to a feature branch | derived from the resolved reference |
| `README.md` | `~215 KB` presented as fact | measured, or labelled an estimate |

**API endpoint count:** the implementation registers **19** routes (`grep` of `r.add(...)` in
`infrastructure/api/server.py`; verified by enumeration, see §6). `reports/progress.md` says 19 — correct.
`docs/api.md` documents them in 14 headings because closely related routes share one, plus `GET /` (the
landing page) which is deliberately excluded from the API reference. The count is now stated once, with
its definition, rather than implied.

**Status terminology:** V/D/L/B are used consistently and none were promoted without execution evidence
in this task.

---

## 5. Required corrections

1. Replace `first_line()` with a bounded, `lstat`-based, symlink-safe reader.
2. Classify each tracked path (`regular`, `symlink`, `broken symlink`, `missing`, `special`) and never
   open anything but a regular file inside the repository.
3. Derive the file count from the index; measure or clearly label the archive size.
4. Resolve the repository reference with a documented order and fall back to a safe repository URL.
5. Percent-encode branch names so `refs/heads/feature/x` produces a valid URL.
6. Parse `git ls-files -z`.
7. Remove `NOISE_SUFFIXES` or implement it.
8. Fix the `reports/architecture.md` reference.
9. Add tests for all of the above, and a CI check that the committed map matches the generator.

---

## 6. Tests needed

| # | Test | Covers |
|---|---|---|
| 1 | tracked-file count equals `git ls-files` | D-2 |
| 2 | categorisation, including the `environmental/` boundary case | potential |
| 3 | output is byte-identical across runs | determinism |
| 4 | branch resolution from a normal branch | D-3 |
| 5 | detached HEAD → safe repository link | D-3 |
| 6 | pull-request context (`GITHUB_HEAD_REF`/`GITHUB_REF`) | D-3 |
| 7 | symlink to an in-repo file → reported as a link, not followed into content | D-1 |
| 8 | symlink outside the repository → target never read (asserted by content) | D-1 |
| 9 | broken symlink → no crash, no read | D-1 |
| 10 | missing tracked path → reported, not opened | D-1 |
| 11 | large file → bounded read | D-4 |
| 12 | binary file → no crash, no content leak | D-4 |
| 13 | correct generated output for a fixture tree | all |
| 14 | stale map detected by `--check` | D-2 |
| 15 | no absolute host paths in output | security |
