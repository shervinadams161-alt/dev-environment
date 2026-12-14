#!/usr/bin/env python3
"""Generate ``docs/REPOSITORY_MAP.md`` — a single file that lets an AI read this repository.

Why this exists
---------------
An AI agent given a GitHub URL has to guess which files matter, and most repositories are large enough
that fetching every file wastes its context on lockfiles and generated assets. This script emits a
manifest listing every tracked file with its size and first line, so an agent can decide what to read
instead of crawling blindly.

It is generated, not written by hand, so it cannot drift from the tree it describes. ``validate.yml``
regenerates it and fails if the committed copy differs.

Safety
------
The map is committed and public, so anything the generator reads becomes public. It therefore:

* lists paths from the **Git index** (``git ls-files -z``), never by walking the directory tree, so
  untracked and ignored files — including runtime state and local secrets — are absent by construction;
* inspects each path with ``lstat`` and refuses to open anything that is not a regular file;
* never follows a symbolic link: a link is reported as a link, and its target is never opened;
* verifies that a resolved path is still inside the repository before reading it;
* reads at most ``MAX_INSPECT_BYTES`` of any file;
* writes only ``docs/REPOSITORY_MAP.md``, and never emits an absolute host path.

Usage:
    .venv/bin/python scripts/repo-map.py            # rewrite docs/REPOSITORY_MAP.md
    .venv/bin/python scripts/repo-map.py --check    # exit 1 if the file is stale
    .venv/bin/python scripts/repo-map.py --ref main # force a reference for the URLs
"""

from __future__ import annotations

import argparse
import os
import stat
import subprocess
import sys
import urllib.parse
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
OUTPUT_REL = Path("docs") / "REPOSITORY_MAP.md"
OUTPUT = REPO_ROOT / OUTPUT_REL

# Upper bound on how much of a single file is read to extract a one-line description. 4 KiB is far more
# than any first line needs and small enough that reading a hundred files costs a few hundred KiB.
MAX_INSPECT_BYTES = 4096

# Longest description kept, in characters. Truncation is explicit rather than silent.
MAX_HINT_CHARS = 110

# Fallback repository identity, used only when no Git remote can be parsed (e.g. an exported tarball).
# It must never be guessed from a directory name.
FALLBACK_REPO = "shervinadams161-alt/dev-environment"

# Categories drive the reading order an agent should follow. The order is deliberate: an agent that reads
# the claims, then the status ledger, then the security model understands this project's *limits* before
# it reads a line of implementation — the only way it can judge the code correctly afterwards.
CATEGORIES: list[tuple[str, str, tuple[str, ...]]] = [
    (
        "Start here",
        "What this is, what it promises, and what it explicitly does not do.",
        ("README.md", "SECURITY.md", "CONTRIBUTING.md", "CHANGELOG.md", "LICENSE"),
    ),
    (
        "Status and honest limits",
        "The status ledger and the failure catalogue. Read before trusting any claim.",
        (
            "reports/progress.md",
            "reports/implementation-notes.md",
            "reports/security-audit.md",
            "reports/environment-audit.md",
            "reports/network-audit.md",
            "reports/hardware-inventory.md",
            "reports/implementation-roadmap.md",
            "reports/repository-map-audit.md",
            "reports/repository-map-fix-report.md",
        ),
    ),
    (
        "Documentation",
        "Architecture, API reference, operations and recovery.",
        ("docs/architecture.md", "docs/api.md", "docs/operations.md", str(OUTPUT_REL)),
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
        (
            "infrastructure/storage/",
            "infrastructure/monitoring/",
            "infrastructure/orchestration/",
            "infrastructure/api/",
        ),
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
        "Bootstrap, install, test, recovery, this generator, and the three workflows.",
        ("scripts/", ".github/"),
    ),
]


# ---------------------------------------------------------------------------------------------
# Git queries
# ---------------------------------------------------------------------------------------------


def _git(*args: str) -> tuple[int, bytes]:
    """Run a git command in the repository and return (exit code, raw stdout).

    Bytes, not text: ``-z`` output is NUL-delimited and filenames may not be valid UTF-8.
    """
    try:
        proc = subprocess.run(
            ["git", "-C", str(REPO_ROOT), *args],
            capture_output=True,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return 1, b""
    return proc.returncode, proc.stdout


def tracked_files() -> list[str]:
    """Every path in the Git index, NUL-delimited.

    ``-z`` rather than newline splitting: a path containing a newline would otherwise be silently
    truncated or merged into its neighbour. ``surrogateescape`` keeps undecodable bytes intact so the
    path can still be opened.
    """
    code, raw = _git("ls-files", "-z")
    if code != 0:
        raise SystemExit("repo-map: not a git repository, or git failed; cannot list tracked files")
    return [
        entry.decode("utf-8", "surrogateescape")
        for entry in raw.split(b"\0")
        if entry
    ]


def detect_remote_slug() -> str:
    """``owner/name`` parsed from ``origin``, falling back to a constant.

    Parsed rather than hardcoded so a fork or a rename does not emit links to someone else's repository.
    Only the URL shape is inspected; nothing is fetched.
    """
    code, raw = _git("remote", "get-url", "origin")
    if code != 0:
        return FALLBACK_REPO
    url = raw.decode("utf-8", "replace").strip()
    if not url:
        return FALLBACK_REPO

    # Accepted shapes: https://host/owner/name(.git), ssh://git@host/owner/name(.git),
    # git@host:owner/name(.git)
    if "://" in url:
        path = urllib.parse.urlparse(url).path
    elif ":" in url:
        path = url.split(":", 1)[1]
    else:
        return FALLBACK_REPO
    parts = [p for p in path.strip("/").split("/") if p]
    if len(parts) < 2:
        return FALLBACK_REPO
    owner, name = parts[-2], parts[-1]
    if name.endswith(".git"):
        name = name[: -len(".git")]
    return f"{owner}/{name}" if owner and name else FALLBACK_REPO


def resolve_reference() -> tuple[str | None, str]:
    """Determine the Git reference the generated links should point at.

    Returns ``(ref, how)``. ``ref`` is ``None`` when no trustworthy reference could be established, in
    which case callers must emit repository-level URLs instead of inventing a branch.

    Resolution order — documented so the behaviour is predictable rather than incidental:

    1. ``--ref`` on the command line (explicit override always wins).
    2. ``SELF_REPO_REF`` environment variable (a documented override for unusual CI setups).
    3. ``GITHUB_HEAD_REF`` — a pull request's *source* branch, which is the commit being read; it is set
       only in ``pull_request`` events.
    4. ``GITHUB_REF`` of the form ``refs/heads/<name>`` — a push to a branch.
    5. The current branch name from ``git symbolic-ref --short HEAD``.
    6. Nothing: detached HEAD outside CI, so ``ref`` is ``None``.

    **Why detached HEAD is not a guess.** The obvious fallback — a tag name, or a short SHA — looks
    helpful and is not: a SHA links *that exact tree*, but the map describes the working tree, which may
    have moved on. Emitting a link that claims to be the source of the current output when it may not be
    is worse than emitting no branch at all. Repository-level URLs are always valid.
    """
    explicit = os.environ.get("SELF_REPO_REF", "").strip()
    if explicit:
        return explicit, "SELF_REPO_REF"

    head_ref = os.environ.get("GITHUB_HEAD_REF", "").strip()
    if head_ref:
        return head_ref, "GITHUB_HEAD_REF (pull request source branch)"

    gh_ref = os.environ.get("GITHUB_REF", "").strip()
    if gh_ref.startswith("refs/heads/"):
        return gh_ref[len("refs/heads/") :], "GITHUB_REF (push to a branch)"
    if gh_ref.startswith("refs/tags/"):
        # A tag checkout in CI genuinely *is* the tree being built, so the tag is a safe, stable link
        # target -- unlike a bare SHA, it has a name a reader can recognise.
        return gh_ref[len("refs/tags/") :], "GITHUB_REF (tag)"

    code, raw = _git("symbolic-ref", "--short", "HEAD")
    if code == 0:
        branch = raw.decode("utf-8", "replace").strip()
        if branch:
            return branch, "current Git branch"

    return None, "none (detached HEAD and no CI reference)"


# ---------------------------------------------------------------------------------------------
# Safe file inspection
# ---------------------------------------------------------------------------------------------


class FileKind:
    REGULAR = "regular"
    SYMLINK = "symlink"
    BROKEN_SYMLINK = "broken symlink"
    MISSING = "missing"
    SPECIAL = "special"


@dataclass(frozen=True)
class Entry:
    path: str
    kind: str
    size: int | None
    hint: str
    #: Symlink target, repository-relative when it stays inside the repository; never an absolute path.
    link_target: str | None = None


def _inside_repo(candidate: Path) -> bool:
    """True when ``candidate`` resolves to a location inside the repository root.

    ``Path.resolve()`` follows symlinks and collapses ``..``, so this answers the question that matters:
    *where does this actually point*. Any failure to resolve is treated as outside.
    """
    try:
        resolved = candidate.resolve()
        root = REPO_ROOT.resolve()
    except (OSError, RuntimeError):
        return False
    return resolved == root or root in resolved.parents


def _display_target(link: Path) -> str | None:
    """Text to show for a symlink, without ever reading the target.

    Reads the link itself (``readlink``), which is metadata, not content. An absolute target is shown
    only as a coarse description rather than the real host path, because the map is public and an
    absolute path leaks the author's filesystem layout.
    """
    try:
        target = os.readlink(link)
    except OSError:
        return None
    if os.path.isabs(target):
        if _inside_repo(link):
            # Inside the repository: safe and useful to show. Re-express it relatively.
            try:
                return str(Path(target).resolve().relative_to(REPO_ROOT.resolve()))
            except (ValueError, OSError):
                pass
        # Outside: describe, do not disclose.
        return "<external target>"
    return target


def read_first_line(path: Path) -> str:
    """First meaningful line of a regular file, reading at most ``MAX_INSPECT_BYTES``.

    Bounded on purpose. The previous implementation read whole files to extract 110 characters, so a
    single large or binary file would be loaded entirely. This reads one 4 KiB chunk and stops.

    Non-regular files are never opened: opening a FIFO blocks forever, and opening a device node can have
    side effects. Binary content is detected and discarded rather than decoded.
    """
    try:
        with path.open("rb") as handle:
            chunk = handle.read(MAX_INSPECT_BYTES)
    except OSError:
        return ""

    if not chunk:
        return ""

    # A NUL byte in the first chunk is the conventional signal for binary content.
    if b"\0" in chunk:
        return "<binary>"

    text = chunk.decode("utf-8", "replace")
    # The final line may be truncated mid-character or mid-word; drop it unless the chunk ended cleanly.
    lines = text.splitlines()
    if len(chunk) == MAX_INSPECT_BYTES and lines:
        lines = lines[:-1] if len(chunk) == MAX_INSPECT_BYTES else lines

    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith(("#!", "#", "//", "*", "-")):
            # Shebang, comment, or Markdown list bullet: not a description.
            continue
        if stripped.startswith(('"""', "'''")):
            body = stripped.strip("\"'").strip()
            if body:
                return body[:MAX_HINT_CHARS]
            continue
        if stripped.startswith(("---", "```")):
            continue
        return stripped[:MAX_HINT_CHARS]
    return ""


def inspect(rel_path: str) -> Entry:
    """Classify one tracked path and, only if it is a regular file inside the repository, describe it.

    The order of checks is the security property:

    1. ``lstat`` — describes the link itself, never its target. A missing path stops here.
    2. If it is a symlink, report it as such and stop. **The target is never opened.**
    3. If it is not a regular file, report the kind and stop. Special files are never opened.
    4. Only now confirm the path resolves inside the repository, then read.
    """
    full = REPO_ROOT / rel_path
    try:
        st = os.lstat(full)
    except FileNotFoundError:
        return Entry(rel_path, FileKind.MISSING, None, "tracked in the index but absent on disk")
    except OSError as exc:
        return Entry(rel_path, FileKind.SPECIAL, None, f"cannot stat: {type(exc).__name__}")

    mode = st.st_mode

    if stat.S_ISLNK(mode):
        target = _display_target(full)
        try:
            resolved_ok = full.exists()
        except OSError:
            resolved_ok = False
        if not resolved_ok:
            return Entry(rel_path, FileKind.BROKEN_SYMLINK, None, f"-> {target}", link_target=target)
        return Entry(rel_path, FileKind.SYMLINK, None, f"-> {target}", link_target=target)

    if not stat.S_ISREG(mode):
        return Entry(rel_path, FileKind.SPECIAL, None, "not a regular file; not opened")

    # Defence in depth: even for a regular file, confirm the resolved location is inside the repository.
    # A parent directory replaced by a symlink would otherwise redirect the read.
    if not _inside_repo(full):
        return Entry(rel_path, FileKind.SPECIAL, None, "resolves outside the repository; not read")

    return Entry(rel_path, FileKind.REGULAR, st.st_size, read_first_line(full))


def human_size(num: int | None) -> str:
    if num is None:
        return "—"
    if num < 1024:
        return f"{num} B"
    if num < 1024 * 1024:
        return f"{num / 1024:.0f} KB"
    return f"{num / (1024 * 1024):.1f} MB"


# ---------------------------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------------------------


def _belongs(path: str, pattern: str) -> bool:
    """Prefix match that respects path boundaries.

    ``path.startswith("environments/")`` would also match ``environmental/notes.md``. Appending a check
    for the boundary makes the mis-filing impossible rather than merely unlikely.
    """
    if pattern.endswith("/"):
        return path.startswith(pattern)
    return path == pattern


def categorise(files: list[str]) -> tuple[dict[str, list[str]], list[str]]:
    groups: dict[str, list[str]] = {name: [] for name, _, _ in CATEGORIES}
    placed: set[str] = set()
    for name, _, patterns in CATEGORIES:
        for pattern in patterns:
            for path in files:
                if path in placed:
                    continue
                if _belongs(path, pattern):
                    groups[name].append(path)
                    placed.add(path)
    return groups, [f for f in files if f not in placed]


def render(reference: str | None, how: str, slug: str) -> str:
    files = tracked_files()
    entries = {path: inspect(path) for path in files}
    groups, leftover = categorise(files)
    count = len(files)

    lines: list[str] = []
    add = lines.append

    add("# Repository map")
    add("")
    add(f"Generated by `scripts/repo-map.py`. **Do not edit by hand** — CI regenerates this file and")
    add("fails if it is stale.")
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
    add("The repository is public. No authentication is required for any of these.")
    add("")

    base = f"https://github.com/{slug}"
    if reference:
        encoded = urllib.parse.quote(reference, safe="/")
        tarball = f"https://codeload.github.com/{slug}/tar.gz/refs/heads/{encoded}"
        contents = f"https://api.github.com/repos/{slug}/contents/<path>?ref={encoded}"
        browse = f"{base}/tree/{encoded}"
        # Only the reference, never how it was found: the *method* differs between a developer checkout
        # and CI ("current Git branch" vs "GITHUB_HEAD_REF"), which would make the committed file
        # impossible to reproduce in both places. The method is reported by --print-ref.
        add(f"Reference used for these links: `{reference}`.")
    else:
        # No trustworthy reference: emit repository-level URLs only. Never invent a branch.
        tarball = None
        contents = f"https://api.github.com/repos/{slug}/contents/<path>"
        browse = base
        add("No branch reference could be determined (detached HEAD outside CI), so these are "
            "repository-level links. Pass `--ref <branch>` to pin them.")
    add("")
    add("```")
    if tarball:
        add("# whole tree as a tarball: one request for every file")
        add(tarball)
    else:
        add("# whole tree as a tarball: substitute a branch or tag")
        add(f"https://codeload.github.com/{slug}/tar.gz/refs/heads/<branch>")
    add("")
    add("# one file's raw content")
    add(contents)
    add("    with header:  Accept: application/vnd.github.raw")
    add("")
    add("# metadata / directory listing")
    add(contents.replace("<path>", "<dir>"))
    add("")
    add(f"# browse in a browser")
    add(browse)
    add("```")
    add("")
    add("Unauthenticated GitHub API requests are limited to 60 per hour per IP. Prefer the tarball for a")
    add("full read; it is a single request.")
    add("")
    add("---")
    add("")
    add("## Contents")
    add("")
    add(f"**{count} tracked files.** Sized so you can plan a read without fetching them.")
    add("")
    add("Sizes and first lines come from the Git index and from a bounded read of each file, so they")
    add("cannot drift from the tree. Symbolic links are reported as links and their targets are never")
    add("opened.")
    add("")

    for name, description, _ in CATEGORIES:
        members = groups.get(name) or []
        if not members:
            continue
        add(f"### {name}")
        add("")
        add(f"*{description}*")
        add("")
        add("| File | Size | Starts with |")
        add("|---|---|---|")
        for path in sorted(members):
            if path == str(OUTPUT_REL):
                # Self-reference: measuring this file would make the map depend on its own output size,
                # so `--check` could never converge (write -> size changes -> table changes -> write...).
                add(f"| `{path}` | (this file) | The index you are reading. |")
                continue
            entry = entries[path]
            hint = entry.hint.replace("|", "\\|")
            add(f"| `{path}` | {human_size(entry.size)} | {hint} |")
        add("")

    if leftover:
        add("### Other")
        add("")
        add("| File | Size | Starts with |")
        add("|---|---|---|")
        for path in sorted(leftover):
            entry = entries[path]
            hint = entry.hint.replace("|", "\\|")
            add(f"| `{path}` | {human_size(entry.size)} | {hint} |")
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
    add("- No symbolic link is ever followed, so no file outside this repository can appear here.")
    add("")

    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate or verify docs/REPOSITORY_MAP.md")
    parser.add_argument("--check", action="store_true", help="exit 1 if the map is stale")
    parser.add_argument("--ref", default=None, help="explicit Git reference for generated URLs")
    parser.add_argument(
        "--print-ref",
        action="store_true",
        help="print the resolved reference and how it was found, then exit",
    )
    parser.add_argument(
        "--root", default=None, help="repository root (defaults to the parent of scripts/)"
    )
    args = parser.parse_args(argv)

    global REPO_ROOT, OUTPUT
    if args.root:
        REPO_ROOT = Path(args.root).resolve()
        OUTPUT = REPO_ROOT / OUTPUT_REL

    if args.print_ref:
        ref, how = resolve_reference()
        print(f"{ref or '<none>'} ({how})")
        return 0

    if args.ref:
        reference, how = args.ref, "--ref"
    else:
        reference, how = resolve_reference()

    content = render(reference, how, detect_remote_slug())

    if args.check:
        if not OUTPUT.exists():
            print(f"{OUTPUT_REL} does not exist; run scripts/repo-map.py", file=sys.stderr)
            return 1
        # Read without following a symlink: the committed map must be a regular file.
        try:
            st = os.lstat(OUTPUT)
        except OSError:
            print(f"{OUTPUT_REL} cannot be inspected", file=sys.stderr)
            return 1
        if not stat.S_ISREG(st.st_mode):
            print(f"{OUTPUT_REL} is not a regular file", file=sys.stderr)
            return 1
        if OUTPUT.read_text(encoding="utf-8") != content:
            print(
                f"{OUTPUT_REL} is stale; run scripts/repo-map.py and commit the result",
                file=sys.stderr,
            )
            return 1
        print(f"{OUTPUT_REL.name} is up to date ({len(content.splitlines())} lines)")
        return 0

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(content, encoding="utf-8")
    print(f"wrote {OUTPUT_REL} ({len(content.splitlines())} lines)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
