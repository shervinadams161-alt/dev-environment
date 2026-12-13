#!/usr/bin/env python3
"""Generate ``docs/REPOSITORY_MAP.md`` — a single file that lets an AI read this repository.

Why this exists
---------------
An AI agent given a GitHub URL has to guess which files matter, and most repositories are large enough
that fetching every file wastes its context on things like lockfiles and generated assets. This script
emits a manifest listing every tracked file with its size and first line, so an agent can decide what to
read instead of crawling blindly.

It is generated, not written by hand, so it cannot drift from the tree it describes. ``validate.yml``
regenerates it and fails if the committed copy differs.

Usage:
    .venv/bin/python scripts/repo-map.py            # rewrite docs/REPOSITORY_MAP.md
    .venv/bin/python scripts/repo-map.py --check    # exit 1 if the file is stale
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
OUTPUT = REPO_ROOT / "docs" / "REPOSITORY_MAP.md"
BRANCH = "arena/beaa36f9-dev-environment"

# Categories drive the reading order an agent should follow. The order is deliberate: an agent that reads
# README -> SECURITY -> progress -> architecture understands this project's *claims and limits* before it
# reads a single line of implementation, which is the only way it can judge the code correctly.
CATEGORIES: list[tuple[str, str, tuple[str, ...]]] = [
    (
        "Start here",
        "What this is, what it promises, and what it explicitly does not do.",
        ("README.md", "SECURITY.md", "CONTRIBUTING.md", "CHANGELOG.md", "LICENSE"),
    ),
    (
        "Status and honest limits",
        "The status ledger and the failure catalogue. Read before trusting any claim.",
        ("reports/progress.md", "reports/implementation-notes.md", "reports/security-audit.md",
         "reports/environment-audit.md", "reports/network-audit.md",
         "reports/hardware-inventory.md", "reports/implementation-roadmap.md"),
    ),
    (
        "Documentation",
        "Architecture, API reference, operations and recovery.",
        ("docs/architecture.md", "docs/api.md", "docs/operations.md", "docs/REPOSITORY_MAP.md"),
    ),
    (
        "Configuration",
        "Typed settings and the egress allowlist. Every knob, with defaults.",
        ("configs/self.toml", "configs/egress-allowlist.toml"),
    ),
    (
        "Infrastructure — core",
        "Config loading, logging, errors, redaction, host capability probing.",
        ("infrastructure/core/",),
    ),
    (
        "Infrastructure — isolation",
        "The security boundary: namespaces, cgroups, Landlock, process supervision.",
        ("infrastructure/execution_runtime/", "infrastructure/security/"),
    ),
    (
        "Infrastructure — workspaces and networking",
        "Lifecycle, snapshots, netns, allowlisting proxy, DNS stub.",
        ("infrastructure/workspace_manager/", "infrastructure/networking/"),
    ),
    (
        "Infrastructure — services",
        "Storage, monitoring, toolchain profiles, API and CLI.",
        ("infrastructure/storage/", "infrastructure/monitoring/",
         "infrastructure/orchestration/", "infrastructure/api/"),
    ),
    (
        "Toolchain profiles",
        "13 declarative environment manifests.",
        ("environments/",),
    ),
    (
        "Tests",
        "What is proven, and how. Privileged tests are skipped by default.",
        ("tests/",),
    ),
    (
        "Tooling and CI",
        "Bootstrap, install, test, recovery, and the three workflows.",
        ("scripts/", ".github/"),
    ),
]

# Files an agent should be able to skip without losing understanding.
NOISE_SUFFIXES = (".gitkeep",)


def tracked_files() -> list[str]:
    out = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "ls-files"], capture_output=True, text=True, check=True
    )
    return [line for line in out.stdout.splitlines() if line]


def first_line(path: Path) -> str:
    """A one-line hint about the file's purpose, taken from its own content.

    Deliberately from the file itself: a hand-written summary here would be one more thing that can be
    wrong, and an agent reading the manifest can already see the real first line when it opens the file.
    """
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    for line in text.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith(("#!", "#", "//", '"""', "'''")):
            return stripped[:110]
        if stripped.startswith(('"""', "'''")) and len(stripped) > 6:
            return stripped.strip("\"'")[:110]
    return ""


def human_size(num: int) -> str:
    if num < 1024:
        return f"{num} B"
    if num < 1024 * 1024:
        return f"{num / 1024:.0f} KB"
    return f"{num / (1024 * 1024):.1f} MB"


def categorise(files: list[str]) -> tuple[dict[str, list[str]], list[str]]:
    groups: dict[str, list[str]] = {name: [] for name, _, _ in CATEGORIES}
    placed: set[str] = set()
    for name, _, patterns in CATEGORIES:
        for pattern in patterns:
            for path in files:
                if path in placed:
                    continue
                if path == pattern or path.startswith(pattern):
                    groups[name].append(path)
                    placed.add(path)
    leftover = [f for f in files if f not in placed]
    return groups, leftover


def render() -> str:
    files = tracked_files()
    groups, leftover = categorise(files)

    lines: list[str] = []
    add = lines.append

    add("# Repository map")
    add("")
    add("Generated by `scripts/repo-map.py`. **Do not edit by hand** — CI regenerates this file and fails")
    add("if it is stale.")
    add("")
    add("A single-file index of this repository, written for an AI agent that has been handed a URL.")
    add("")
    add("## How to read this repository")
    add("")
    add("Follow the categories in order. The first two exist so that you can judge the rest:")
    add("")
    add("1. **Start here** — what the project claims.")
    add("2. **Status and honest limits** — how much of that is verified, and what is knowingly missing.")
    add("3. Everything else — implementation, in dependency order.")
    add("")
    add("Reading the implementation first will make it look more complete than it is. The status ledger")
    add("(`reports/progress.md`) marks every component **V** (verified by execution), **D** (documented),")
    add("**L** (known limitation) or **B** (blocked, with the reason).")
    add("")
    add("## Fetching the code")
    add("")
    add("The repository is public. No authentication is required for any of these:")
    add("")
    add("```")
    repo = "shervinadams161-alt/dev-environment"
    add(f"# whole tree as a tarball (105 files, ~215 KB)")
    add(f"https://codeload.github.com/{repo}/tar.gz/refs/heads/{BRANCH}")
    add("")
    add(f"# one file's raw content")
    add(f"https://api.github.com/repos/{repo}/contents/<path>?ref={BRANCH}")
    add(f"    with header:  Accept: application/vnd.github.raw")
    add("")
    add(f"# metadata / directory listing")
    add(f"https://api.github.com/repos/{repo}/contents/<dir>?ref={BRANCH}")
    add("```")
    add("")
    add("Unauthenticated GitHub API requests are limited to 60 per hour per IP. Prefer the tarball for a")
    add("full read; it is a single request.")
    add("")
    add("---")
    add("")
    add("## Contents")
    add("")
    add(f"**{len(files)} tracked files.** Sized so you can plan a read without fetching them.")
    add("")

    for name, description, _ in CATEGORIES:
        entries = groups.get(name) or []
        if not entries:
            continue
        add(f"### {name}")
        add("")
        add(f"*{description}*")
        add("")
        add("| File | Size | Starts with |")
        add("|---|---|---|")
        for path in sorted(entries):
            full = REPO_ROOT / path
            if path == str(OUTPUT.relative_to(REPO_ROOT)):
                # Self-reference: measuring this file would make the map depend on its own output size,
                # so `--check` could never converge (write -> size changes -> table changes -> write...).
                add(f"| `{path}` | (this file) | The index you are reading. |")
                continue
            size = human_size(full.stat().st_size) if full.exists() else "—"
            hint = first_line(full) if full.exists() else ""
            hint = hint.replace("|", "\\|")
            add(f"| `{path}` | {size} | {hint} |")
        add("")

    if leftover:
        add("### Other")
        add("")
        add("| File | Size | Starts with |")
        add("|---|---|---|")
        for path in sorted(leftover):
            full = REPO_ROOT / path
            size = human_size(full.stat().st_size) if full.exists() else "—"
            hint = first_line(full).replace("|", "\\|")
            add(f"| `{path}` | {size} | {hint} |")
        add("")

    add("---")
    add("")
    add("## Reading order for a large-context agent")
    add("")
    add("If you can only read a few files, read these, in this order:")
    add("")
    add("1. `README.md` — capability table marked with verification status.")
    add("2. `reports/progress.md` — every component with V/D/L/B and the evidence for each.")
    add("3. `SECURITY.md` — threat model: what is defended, and what is explicitly out of scope.")
    add("4. `docs/architecture.md` — how the pieces fit.")
    add("5. `infrastructure/execution_runtime/cgroups.py` and `namespace_backend.py` — the actual boundary.")
    add("6. `reports/implementation-notes.md` — the failure catalogue; it explains why the code looks the")
    add("   way it does.")
    add("")
    add("## What is *not* here")
    add("")
    add("- No vendored dependencies. The control plane is Python standard library only.")
    add("- No generated assets, binaries, or runtime state. `var/` contains only `.gitkeep` placeholders.")
    add("- No credentials. The preview token is gitignored and generated locally.")
    add("")

    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="exit 1 if the map is stale")
    args = parser.parse_args()

    content = render()
    if args.check:
        if not OUTPUT.exists():
            print(f"{OUTPUT} does not exist; run scripts/repo-map.py", file=sys.stderr)
            return 1
        if OUTPUT.read_text(encoding="utf-8") != content:
            print(
                f"{OUTPUT} is stale; run scripts/repo-map.py and commit the result",
                file=sys.stderr,
            )
            return 1
        print(f"{OUTPUT.name} is up to date")
        return 0

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(content, encoding="utf-8")
    print(f"wrote {OUTPUT.relative_to(REPO_ROOT)} ({len(content.splitlines())} lines)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
