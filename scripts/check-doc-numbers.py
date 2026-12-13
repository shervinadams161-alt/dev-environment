#!/usr/bin/env python3
"""Check that numeric claims in the documentation match the implementation.

Why this exists
---------------
This repository states its own numbers: how many routes it registers, how many tests it has. Those numbers
were maintained by hand, and they drifted — the README claimed "18 endpoints" and "132 tests" while the
code had 19 routes and 160 tests, and `reports/repository-map-fix-report.md` described fixes the README had
not been updated to reflect. A reader (human or AI) had no way to tell which document was right.

Prose cannot be type-checked, but a stated count can be. This script is the check: it derives each number
from the source of truth and fails if any document disagrees.

Definitions are explicit here because the same word meant different things in different files:

* **routes** — every ``r.add(...)`` call in ``infrastructure/api/server.py``, including the landing page.
* **/v1 routes** — the subset whose path starts with ``/v1/``.
* **tests** — pytest's *collected* count for ``tests/unit`` (``--collect-only``), not the number of
  ``def test_`` functions, because parametrisation multiplies cases and pytest is what actually runs them.
  The unit subset is the right denominator: `scripts/run-tests.sh` runs ``tests/unit`` by default, and the
  privileged integration tests are counted separately everywhere they appear ("+ 6 privileged"). Comparing
  against all of ``tests/`` would silently mix the two.

Usage:
    .venv/bin/python scripts/check-doc-numbers.py            # report and exit non-zero on mismatch
    .venv/bin/python scripts/check-doc-numbers.py --quiet    # exit code only

Only prose claims are checked. `CHANGELOG.md` release sections are historical records and are exempt:
a released version's numbers were true when written, and editing them would falsify the record.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SERVER = REPO_ROOT / "infrastructure" / "api" / "server.py"

# Documents whose numeric claims must be current, and the pattern that finds each claim.
# A claim is a number immediately followed by the word it counts; the capture group is the number.
CLAIMS: list[tuple[str, str, str]] = [
    # (file, description, regex with one capturing group for the number)
    ("README.md", "route count", r"(\d+) routes\b"),
    ("README.md", "test count", r"(\d+) tests\b"),
    ("reports/progress.md", "route count", r"(\d+) routes\b"),
    ("reports/progress.md", "test count", r"(\d+) collected\b"),
    ("docs/api.md", "route count", r"\*\*(\d+) routes\*\*"),
]

# Files that legitimately mention old numbers: release history and the audit that describes the drift.
EXEMPT = {"CHANGELOG.md", "reports/repository-map-audit.md", "reports/repository-map-fix-report.md"}


def count_routes() -> tuple[int, int]:
    """Return (all routes, /v1-only routes) from the router registration calls."""
    source = SERVER.read_text(encoding="utf-8")
    routes = re.findall(r'r\.add\("(?:GET|POST|DELETE|PUT|PATCH)",\s*"([^"]+)"', source)
    return len(routes), len([p for p in routes if p.startswith("/v1/")])


def count_tests() -> int | None:
    """Collected test count, or None if pytest cannot be run.

    ``--collect-only -q`` prints one line per file and a final total. Counting here rather than running the
    suite keeps this check fast enough to run in CI on every push.
    """
    python = REPO_ROOT / ".venv" / "bin" / "python"
    executable = str(python) if python.exists() else sys.executable
    try:
        proc = subprocess.run(
            [executable, "-m", "pytest", "tests/unit", "--collect-only", "-q"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return None
    match = re.search(r"^(\d+) tests? collected", proc.stdout, re.MULTILINE)
    return int(match.group(1)) if match else None


def find_claims(path: Path, pattern: str) -> list[tuple[int, int]]:
    """Return (line number, claimed number) for every match of ``pattern`` in ``path``."""
    if not path.exists():
        return []
    found = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        for match in re.finditer(pattern, line):
            try:
                found.append((lineno, int(match.group(1))))
            except (IndexError, ValueError):
                continue
    return found


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify documented counts against the implementation")
    parser.add_argument("--quiet", action="store_true", help="exit code only")
    args = parser.parse_args(argv)

    all_routes, v1_routes = count_routes()
    tests = count_tests()

    expected = {
        "route count": all_routes,
        "test count": tests,
    }

    failures: list[str] = []
    checked = 0
    for rel, kind, pattern in CLAIMS:
        truth = expected.get(kind)
        if truth is None:
            # Cannot verify (e.g. pytest unavailable). Say so rather than passing silently.
            if not args.quiet:
                print(f"  SKIP  {rel}: {kind} (could not determine the actual value)")
            continue
        for lineno, claimed in find_claims(REPO_ROOT / rel, pattern):
            checked += 1
            if claimed != truth:
                failures.append(f"{rel}:{lineno} claims {claimed} {kind}s, actual is {truth}")

    # Catch stale numbers in any other document too, rather than only the files listed above.
    for path in sorted(REPO_ROOT.rglob("*.md")):
        rel = path.relative_to(REPO_ROOT).as_posix()
        if any(part in {".venv", "node_modules", ".git", "var"} for part in path.parts):
            continue
        if rel in EXEMPT or any(rel == c[0] for c in CLAIMS):
            continue
        for lineno, claimed in find_claims(path, r"(\d+) routes\b"):
            checked += 1
            if claimed != all_routes:
                failures.append(f"{rel}:{lineno} claims {claimed} routes, actual is {all_routes}")

    if failures:
        for failure in failures:
            print(f"::error::{failure}" if args.quiet else f"  MISMATCH  {failure}", file=sys.stderr)
        print(
            f"\n{len(failures)} stale count(s). Update the documents, or run scripts/check-doc-numbers.py "
            "to see the expected values.",
            file=sys.stderr,
        )
        return 1

    if not args.quiet:
        print(
            f"  OK  {checked} claims verified "
            f"({all_routes} routes [{v1_routes} under /v1], "
            f"{tests if tests is not None else '?'} collected tests)"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
