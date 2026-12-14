# Documentation consistency report

**Date:** 2026-12-14 · **Branch:** `arena/15fd8d59-dev-environment` (base `d809f90`, final
implementation head `4541594`)
**Scope:** documentation and generated repo metadata only. No application code, infrastructure,
tests, or configuration were modified. No historical audit evidence was deleted; era-specific
numbers and SHAs are preserved and labeled.

Every status in this report uses the agreed vocabulary: **VERIFIED** (executed here, evidence
recorded), **IMPLEMENTED** (code exists and passes its tests; the specific end-to-end scenario not
executed), **DOCUMENTED** (written down deliberately, not independently executed), **NOT TESTED**
(no evidence either way; recorded so a green run cannot imply it), **BLOCKED** (cannot be done in
this environment; reason recorded), **FAILED** (executed and did not meet its criterion).

---

## 1. Documents reviewed and modified

**Reviewed (all content):** `README.md`, `CHANGELOG.md` (exempt from count-checking as historical
release record — checked visually), `docs/api.md`, `docs/architecture.md`, `docs/operations.md`,
`docs/security-model.md`, `docs/agent-integration-contract.md`, `docs/REPOSITORY_MAP.md` (generated),
and all 14 files in `reports/` (`progress.md`, `production-readiness-report.md`,
`production-readiness-baseline.md`, `performance-baseline.md`, `integration-test-report.md`,
`security-hardening-report.md`, `documentation-consistency-report.md` (this file),
`environment-audit.md`, `hardware-inventory.md`, `network-audit.md`, `security-audit.md`,
`implementation-notes.md`, `implementation-roadmap.md`, `publication-verification.md`,
`repository-map-audit.md`, `repository-map-fix-report.md`). Tooling was read but not modified:
`scripts/check-doc-numbers.py`, `scripts/repo-map.py`, `.github/workflows/validate.yml`.

**Modified:** `README.md`, `reports/progress.md`, `reports/production-readiness-report.md`,
`reports/security-hardening-report.md`, `reports/production-readiness-baseline.md`,
`reports/environment-audit.md`, `reports/publication-verification.md`,
`reports/repository-map-fix-report.md`, `reports/implementation-notes.md`,
`docs/REPOSITORY_MAP.md` (regenerated), `reports/documentation-consistency-report.md` (new).

## 2. Inconsistencies found and corrections applied

| # | Inconsistency | Where | Correction |
|---|---|---|---|
| 1 | Commit SHA `a12a566` cited, but that commit was **amended away** before push; the real remote SHA is `59163af` | `security-hardening-report.md` §8; `production-readiness-report.md` §7 changelog | Both refs corrected to `59163af` with a note that `a12a566` was the pre-amend SHA and never existed on the remote |
| 2 | "head `da17f4c`" — stale after the later CI-evidence commits | `production-readiness-report.md` header | Now "head `4541594`" |
| 3 | Changelog missing the final commits (`28ae132`, `4541594`) | `production-readiness-report.md` §7 | Rows added; the documentation-consistency commit is listed without a self-SHA (a self-referential SHA would be wrong the moment the commit exists — the `a12a566` lesson) |
| 4 | CI evidence cited a single run set and a two-step failure chronology; reality is **four** run sets with two failures of the same gate | `production-readiness-report.md` §3 | Full chronology recorded: `8381dcb` → 1 fail (runs 49272980668/664/674); `da17f4c` → 10/10 (49273353804/841/848); `28ae132` → 1 fail (49273644389/424/482, map staled again by a docs edit); `4541594` → 10/10 (**49273967490/496/7568**, the definitive set) |
| 5 | `progress.md` header "Status as of 2026-12-13" predates Phase 2 and the final state | `reports/progress.md` | Header rewritten: date 2026-12-14, final state (16 findings fixed or documented, 187 unit + 8 privileged green, READY WITH MINOR LIMITATIONS) with links to the readiness and consistency reports |
| 6 | Defect arithmetic disagreed: `progress.md` "13 defects found and **12 fixed**" vs readiness §1 "every one … fixed … except the documented non-goals" | `reports/progress.md`, `reports/production-readiness-report.md` §1 | Unified to the register's fact: 16 findings (S-1…S-16) in **13 defect entries** (S-3/S-11 share one; S-7 documented non-goal; S-10 dead-code cleanup); **12 entries fully fixed + re-verified**; S-9 **partially fixed** (per-workspace `resolv.conf` wiring) with the in-workspace DNS stub a documented non-goal. Readiness §1 now says exactly this |
| 7 | README claimed "**nine of nine gates pass**" — dated to the previous branch's PR; PR #2 shows 10 check rows | `README.md` §CI | Now states 9 jobs / 10 check rows (unit-test matrix) and cites the verified PR #2 evidence on head `4541594` (runs 49273967490/496/7568), plus the two recorded map-staleness failures |
| 8 | "6 skipped" statistics (132+6sk, 164+6sk, 160+6sk, 170) appear without era labels and can read as current | `progress.md`, `production-readiness-baseline.md`, `publication-verification.md`, `repository-map-fix-report.md`, `implementation-notes.md` | All labeled as historical/as-of-phase; current numbers stated alongside. Baseline table rows now say "at `5cc2383`" with a pointer to post-fix counts. Nothing deleted |
| 9 | Baseline "Full suite 170 passed" row lacked the baseline-commit qualifier | `production-readiness-baseline.md` | Now "at `5cc2383` — baseline-era counts, kept as audit evidence" |
| 10 | `progress.md` test-count row "187 collected + 8 privileged … explicitly skipped" did not state the skip semantics precisely | `reports/progress.md` | Now: 187 collected unit tests pass (**0 skipped**) + 8 privileged integration tests — all 8 skipped without `SELF_TEST_PRIVILEGED=1`, 8 pass with it |
| 11 | `arena/beaa36f9-dev-environment`-era reports carried era-specific branch refs, SHAs and counts with no "historical record" banner (`environment-audit.md`, `publication-verification.md`, `repository-map-fix-report.md`, `implementation-notes.md`) | those 4 files | A **HISTORICAL RECORD** banner added to each, naming the era branch/SHAs/counts and pointing to the current documents. Evidence inside left byte-identical. (`repository-map-audit.md` already had its banner) |
| 12 | `docs/REPOSITORY_MAP.md` (generated) embedded sibling-doc links that resolve from `reports/` but **break when rendered from `docs/`** — found by a full link scan | `production-readiness-report.md` companion-links block | Source links rewritten to `../reports/<name>` targets, which resolve from **both** locations; the generator was left untouched and the map regenerated |
| 13 | Draft wording "8 collected" (privileged) would match the doc-number checker's `(\d+) collected` pattern and be misread as a claim of 8 unit tests — caught by the checker itself during this pass | `reports/progress.md` | Reworded ("all 8 are skipped without …"); checker back to 6 claims verified. Recorded because it shows the checker working against its own repo's docs |
| 14 | Draft progress verdict said "11 of 12 criteria" — contradicted by the scorecard's 12×VERIFIED | `reports/progress.md` | Corrected to 12/12 VERIFIED with verdict READY WITH MINOR LIMITATIONS; the limitations are the §5 caveats, not unmet criteria |
| 15 | First push of this pass (`4045ed3`) **failed CI's map gate**: the generator lists files via `git ls-files`, and the new report was regenerated *before* `git add`, so the local map self-consistently omitted the 122nd file while CI (where it is tracked) rendered 122 rows — caught by `repo-map.py --check`, not by the local run | `docs/REPOSITORY_MAP.md` | Map regenerated **after** the file was tracked (278 lines, 122 files); process rule recorded: regenerate only with every new file staged. The CI gate working as intended — a third recorded instance of the same class on this branch |

## 3. Test-count reconciliation (canonical values)

| Suite | Verified result | Where stated now | Era labels applied to |
|---|---|---|---|
| Unit (`pytest tests/unit`) | **187 passed, 0 skipped** (~9.8–10 s) | README, progress.md, readiness §3 | — |
| Privileged (`SELF_TEST_PRIVILEGED=1 pytest tests/integration`) | **8 passed** (6 resource-limit + 2 recovery); without the flag: **8 skipped** | README, progress.md, readiness §3 | — |
| Doc-number checker | "6 claims verified (19 routes [18 under /v1], 187 collected tests)" | readiness §3 | — |
| 26 passed / 51 passed | early-build phases | `implementation-notes.md` | banner: historical record |
| 132 passed, 6 skipped | mid-build phase | `progress.md` | inline note: as of that phase |
| 160 passed, 6 skipped; "132 tests" | `arena/beaa36f9` era | `repository-map-fix-report.md` | banner + checker exemption (by design) |
| 164 passed / 6 skipped; 6 passed privileged; 170 full | baseline at `5cc2383` | `production-readiness-baseline.md`, `publication-verification.md`, `progress.md` | "at `5cc2383`" / banners |

## 4. SHAs, branch and PR references verified against GitHub (2026-12-14)

| Reference | Status | Note |
|---|---|---|
| `d809f90` (base) | VERIFIED | still the merge-base of the session branch |
| `e9a07a8`, `c15587a`, `59163af`, `8381dcb`, `da17f4c`, `28ae132`, `4541594`, `4045ed3` | VERIFIED | `git log` + remote head; `4045ed3` is the documentation-consistency pass (follow-up commit refreshes the generated map with the new report tracked) |
| `a12a566` | FAILED as a reference | amended away pre-push; corrected everywhere to `59163af` |
| `fd3769c`, `aa945a3` | historical (VERIFIED as history) | `arena/beaa36f9` era; kept in labeled historical reports |
| Branch `arena/15fd8d59-dev-environment` | VERIFIED | current session branch in all live documents |
| Branch `arena/beaa36f9-dev-environment` | historical | remains only inside banner-labeled historical records |
| PR #2 → `main` | **OPEN** (MERGEABLE), 10/10 checks green on `4541594` | cited in README, readiness §3/§7, progress.md; not merged |
| PR #1 (`arena/beaa36f9-…`) | OPEN | referenced only where historically accurate |

## 5. Known limitations — preserved verbatim (and re-checked after every edit)

1. **No direct DNS resolution inside workspaces** — proxy-only egress, `NO_PROXY=""`; gateway DNS
   stub is the future option (S-9 residual). *(security-model.md non-goals; readiness §5.1)*
2. **The Prometheus metrics endpoint binds `0.0.0.0:9464`** — firewall it on shared hosts.
   *(readiness §5.2)*
3. **FD inheritance is code-verified only** (`close_fds=True`) — no live leak probe executed
   (**NOT TESTED**). *(security-hardening §1; readiness §5.4)*
4. **Browser cold start and multi-workspace capacity are NOT MEASURED.** *(readiness §5.3;
   performance-baseline "Not measured")*
5. **Kernel escape and side-channel isolation are outside the security guarantees.**
   *(security-model.md non-goals; readiness §5.5)*

Additional documented residuals kept in place: S-7 browser sandbox escape (best-effort
containerization only); rate-limit counters ride on usage events (no dedicated memory).

## 6. Validation commands and their actual results (2026-12-14, final tree)

| Command | Result |
|---|---|
| `.venv/bin/python -m pytest tests/unit -q` | **187 passed, 0 skipped in 9.98s** |
| `SELF_TEST_PRIVILEGED=1 .venv/bin/python -m pytest tests/integration -q` | **8 passed in 8.75s** |
| `.venv/bin/python -m pytest tests/integration -q` (no flag) | **8 skipped in 0.01s** (documented, not faked) |
| `python3 scripts/check-doc-numbers.py` | `OK  6 claims verified (19 routes [18 under /v1], 187 collected tests)`, exit 0 |
| `python3 scripts/repo-map.py` then `--check` | regenerated (278 lines, 122 tracked files) and `REPOSITORY_MAP.md is up to date (278 lines)`; the first attempt at `4045ed3` rendered 121 rows because the new report was untracked at generation time — see #15 |
| validate.yml "Every documented path exists" step (exact script) | `all documented paths resolve` |
| validate.yml "Documented numbers match" step | = check-doc-numbers above, exit 0 |
| `sh -n scripts/*.sh` | OK ×4 (`bootstrap.sh`, `cleanup-mounts.sh`, `install.sh`, `run-tests.sh`) |
| Full relative-link scan of README + docs/ + reports/ | 19 relative links, all resolve (the checker found and prompted fix #12; this file's own link from `progress.md` resolves once this file exists) |
| `gh pr checks 2` | 10/10 pass on `4541594` (runs 49273967490/496/7568) |

## 7. Remaining documentation issues (open, with reasons)

1. **`docs/REPOSITORY_MAP.md` is inherently stale-prone**: any edit to any file (including reports)
   stales it, and its per-file descriptions can quote source markdown links (mitigated here at the
   source, see #12). A generator hardening (e.g. content hashing, link flattening) would fix the
   class of failure; that is a **code** change and out of this task's scope. The CI gate
   (`repo-map.py --check`) correctly catches every instance — twice on this branch.
2. **S-9 in-workspace DNS stub remains absent** — a documented non-goal, not a doc error. The docs
   are consistent about it.
3. **Historical reports still name `arena/beaa36f9-dev-environment`, `fd3769c`/`aa945a3`, and
   132/160/164-era counts** — by design (audit evidence), each now banner-labeled.
4. **`CHANGELOG.md` release sections carry historical numbers** — exempt from the number checker by
   design ("historical records"); left untouched.
5. **The metrics bind, FD-inheritance non-probe, unmeasured browser/capacity numbers, and
   kernel/side-channel non-goals** are documentation-accurate but product-level open items — they
   belong in any future engineering work, tracked in `production-readiness-report.md` §5.
6. **PR #1** (`arena/beaa36f9-dev-environment`) is still open and is referenced by historical
   documents; closing/merging it is an explicit user decision, out of scope here.
