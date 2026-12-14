# Publication verification — public branch independently inspected

> **HISTORICAL RECORD (2026-12-14).** This verification ran against the earlier branch
> `arena/beaa36f9-dev-environment` and the counts/SHAs below (164 passed / 6 skipped, `fd3769c`,
> `aa945a3`) describe **that** tree exactly as it was. They are kept unchanged as audit evidence;
> for the current branch (`arena/15fd8d59-dev-environment`) and current counts see
> `reports/production-readiness-report.md` and `reports/documentation-consistency-report.md`.

This document exists because a review asserted that the published branch still contained the old
implementation. Rather than answer from memory, every claim was checked against a **fresh clone of the
public repository**, and every command's output is recorded below.

---

## 1. What was actually fetched

```
$ git clone --branch arena/beaa36f9-dev-environment \
      https://github.com/shervinadams161-alt/dev-environment.git fresh
$ git rev-parse HEAD
fd3769cb57ffda85d790b9ba5bffa776274b3bb7

$ git ls-remote origin refs/heads/arena/beaa36f9-dev-environment
fd3769cb57ffda85d790b9ba5bffa776274b3bb7
```

The clone's HEAD equals the remote's head, and the local branch in the working repository is the same
commit. The clone is the public branch, not a working copy.

```
$ git log --oneline -5
fd3769c fix(docs): stale counts in README, and a checker so they cannot drift again
aa945a3 fix(repo-map): make output and tests independent of the environment
079151a fix(repo-map): symlink traversal, hardcoded stats/branch, bounded reads
b743e4e docs: add a generated repository map so an AI can read this repo from one link
c1ba7c7 ci: drop dependency-review, move actions to Node 24 (first run: 9/9 gates)
```

The three fix commits are present **on the public branch itself**, not only locally.

---

## 2. Claim-by-claim verification

Every claim was tested against the fresh clone. Commands and output below are verbatim.

### Claim 1 — "`scripts/repo-map.py` still contains a hardcoded `BRANCH` constant" — **FALSE**

```
$ grep -n "^BRANCH" scripts/repo-map.py
(no output)
```

The constant does not exist. Instead, `resolve_reference()` is present and resolves dynamically.

### Claim 2 — "The map still reports *105 files, ~215 KB*" — **FALSE**

```
$ grep -n "105 files\|215 KB" docs/REPOSITORY_MAP.md scripts/repo-map.py
(no output)

$ grep "tracked files" docs/REPOSITORY_MAP.md
**111 tracked files.** Sized so you can plan a read without fetching them.
```

`git log -S "105 files, ~215 KB"` shows exactly two commits touching that string: `b743e4e` introduced it
and `079151a` removed it. No present version contains it.

### Claim 3 — "`first_line()` still uses `path.read_text()` without bounded reading" — **FALSE**

```
$ grep -n "def first_line" scripts/repo-map.py
(no output — the function does not exist)

$ grep -n "read_first_line\|MAX_INSPECT_BYTES" scripts/repo-map.py
23:* reads at most ``MAX_INSPECT_BYTES`` of any file;
49:MAX_INSPECT_BYTES = 4096
309:def read_first_line(path: Path) -> str:
```

The old function was replaced by `read_first_line()`, which performs one bounded binary read of at most
4096 bytes.

### Claim 4 — "`tracked_files()` still uses line-oriented `git ls-files` parsing" — **FALSE**

```
$ grep -n "ls-files" scripts/repo-map.py
163:    code, raw = _git("ls-files", "-z")

$ sed -n '/def tracked_files/,/^def /p' scripts/repo-map.py | grep -c "splitlines"
0
```

NUL-delimited (`-z`) with zero `splitlines()` calls in that function.

### Claim 5 — "The generator does not contain the claimed `lstat`-based symlink protection" — **FALSE**

```
$ grep -c "os.lstat" scripts/repo-map.py
2

$ grep -n "S_ISLNK\|S_ISREG\|FileKind.SYMLINK" scripts/repo-map.py
375:    if stat.S_ISLNK(mode):
383:        return Entry(rel_path, FileKind.SYMLINK, None, f"-> {target}", link_target=target)
385:    if not stat.S_ISREG(mode):
618:        if not stat.S_ISREG(st.st_mode):
```

### Claim 6 — "`NOISE_SUFFIXES` remains unused" — **FALSE**

```
$ grep -n "NOISE_SUFFIXES" scripts/repo-map.py
(no output)
```

The constant was deleted in `079151a`.

### Claim 7 — "The generated `REPOSITORY_MAP.md` still contains stale branch-pinned URLs" — **FALSE**

The map contains one line:

```
$ grep -n "Reference used" docs/REPOSITORY_MAP.md
24:Reference used for these links: `arena/beaa36f9-dev-environment`.
```

That is **not** a hardcoded value; it is the resolved reference, and it changes with the branch. Proved by
running the generator in the public clone under three different Git states:

```
$ git rev-parse --abbrev-ref HEAD        -> arena/beaa36f9-dev-environment
$ python3 scripts/repo-map.py --print-ref -> arena/beaa36f9-dev-environment (current Git branch)

$ git checkout -b proof-branch-xyz
$ python3 scripts/repo-map.py --print-ref -> proof-branch-xyz (current Git branch)

$ git checkout --detach
$ python3 scripts/repo-map.py --print-ref -> <none> (none (detached HEAD and no CI reference))
```

A hardcoded constant could not produce three different answers, and in particular could not produce
`<none>` — the mandated safe behaviour for a detached HEAD.

### Claim 8 — "The fix report claims changes that are not present in the publicly visible implementation" — **FALSE**

The claimed changes are present, as shown above. The strongest independent proof is that the tests
shipping with the code pass **from the public clone**:

```
$ pytest tests -q
164 passed, 6 skipped in 9.82s

$ python3 scripts/repo-map.py --check
REPOSITORY_MAP.md is up to date (267 lines)
exit=0
```

`tests/unit/test_repo_map.py` is 593 lines in the public clone and includes the security tests that fail if
the generator follows a symlink. Those tests passing means the protection is in the published code.

Regenerating the map from the public clone leaves the working tree clean, i.e. the committed map is
byte-identical to what the published generator produces:

```
$ python3 scripts/repo-map.py && git status --short
(no output)
```

---

## 3. Summary

| # | Claim | Verdict | Evidence |
|---|---|---|---|
| 1 | hardcoded `BRANCH` | **false** | grep: no match |
| 2 | `105 files, ~215 KB` | **false** | grep: no match; map says 111 |
| 3 | unbounded `first_line()` | **false** | function absent; `MAX_INSPECT_BYTES = 4096` |
| 4 | line-oriented `ls-files` | **false** | `-z`; zero `splitlines` |
| 5 | no `lstat` protection | **false** | `os.lstat` ×2, `S_ISLNK`/`S_ISREG` present |
| 6 | unused `NOISE_SUFFIXES` | **false** | grep: no match |
| 7 | stale branch-pinned URLs | **false** | reference resolves; three states produce three answers |
| 8 | claimed changes absent | **false** | 164 tests pass from the public clone |

**8 of 8 claims are contradicted by the public branch at `fd3769c`.**

---

## 4. Why the review may have disagreed

Not an excuse — a diagnosis, because a reader who cannot reproduce a result needs to know why.

The review lists eight defects **verbatim from the pre-fix audit** (`reports/repository-map-audit.md`), in
the audit's order and with its phrasing. Every one of them was true of commit `b743e4e` and earlier. The
audit report is intentionally still in the tree, because it is the record of what was wrong.

Two plausible mechanisms:

1. **The review read the audit report as a description of current state.** It is a historical finding list.
   Its own header says it records defects to fix, not defects that remain.
2. **The review inspected a cached copy.** Two of the earlier round's three claims (`105 files`, old
   `repo-map.py`) were also false against the live files but true of `b743e4e`.

This is worth fixing structurally rather than arguing about: the audit report now carries an explicit
**RESOLVED** banner at the top pointing at the commit that fixed each finding, so a reader arriving at it
cannot mistake a historical defect list for a current one.

---

## 5. How to reproduce this verification

```sh
git clone --branch arena/beaa36f9-dev-environment \
  https://github.com/shervinadams161-alt/dev-environment.git
cd dev-environment
git rev-parse HEAD                       # expect fd3769c
grep -n "^BRANCH" scripts/repo-map.py    # expect nothing
grep "tracked files" docs/REPOSITORY_MAP.md
python3 scripts/repo-map.py --print-ref
python3 scripts/repo-map.py --check
pytest tests -q
```

No credentials are needed; the repository is public.
