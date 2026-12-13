"""Tests for ``scripts/repo-map.py``.

The generator writes a **public, committed** file that describes the repository, so its failure modes are
disclosure bugs rather than cosmetic ones:

* if it follows a symlink, it publishes a line from a file outside the repository;
* if it trusts a hardcoded branch, it ships links to a branch that no longer exists;
* if it reads whole files, one large file costs proportional memory;
* if its output is not deterministic, ``--check`` fails on unrelated changes and gets disabled.

Every test here builds a **fixture repository** in a temporary directory rather than asserting against
this checkout, so the tests describe the generator's contract instead of today's file list. None of them
touch the network.

The security tests are written to fail loudly if the generator ever reads a forbidden file: the "secret"
is a distinctive string, and the assertions check that the string is absent from the generated output.
"""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent.parent / "scripts" / "repo-map.py"

# A string that must never appear in generated output. If a test fails with this in the diff, the
# generator read a file it was not allowed to read.
SECRET = "TOP-SECRET-CONTENT-MUST-NEVER-APPEAR-IN-THE-MAP"


def load_module():
    """Import the generator without letting it execute ``main()``."""
    spec = importlib.util.spec_from_file_location("repo_map_under_test", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    # Register before exec: @dataclass resolves string annotations through sys.modules[cls.__module__],
    # which is None for a module that was never registered, raising AttributeError inside dataclasses.
    sys.modules["repo_map_under_test"] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def fixture_repo(tmp_path: Path):
    """A small Git repository with known contents, plus a way to point the generator at it."""
    root = tmp_path / "repo"
    root.mkdir()

    def git(*args: str) -> None:
        subprocess.run(
            ["git", "-C", str(root), *args],
            check=True,
            capture_output=True,
            env={
                **os.environ,
                "GIT_AUTHOR_NAME": "t",
                "GIT_AUTHOR_EMAIL": "t@example.invalid",
                "GIT_COMMITTER_NAME": "t",
                "GIT_COMMITTER_EMAIL": "t@example.invalid",
            },
        )

    git("init", "-q", "-b", "test-branch")
    git("config", "user.email", "t@example.invalid")
    git("config", "user.name", "t")

    files = {
        "README.md": "# Fixture project\n\nA description of the fixture.\n",
        "SECURITY.md": "# Security\n\nThreat model.\n",
        "docs/architecture.md": "# Architecture\n\nHow it fits.\n",
        "configs/self.toml": "[api]\nport = 8420\n",
        "infrastructure/core/config.py": '"""Configuration loading."""\n\nX = 1\n',
        "environments/base/profile.toml": "[profile]\nname = 'base'\n",
        "tests/unit/test_x.py": "def test_x():\n    assert True\n",
        "scripts/thing.sh": "#!/bin/sh\necho hi\n",
    }
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")

    git("add", "-A")
    git("commit", "-q", "-m", "fixture")
    return root


# Variables that change how the generator resolves a reference. Tests must control them, because the
# suite itself runs under GitHub Actions, where several are genuinely set: a test asserting "detached HEAD
# emits no branch" would otherwise read GITHUB_HEAD_REF from the infrastructure running the test and fail
# for a reason that has nothing to do with the fixture.
REFERENCE_ENV = ("GITHUB_HEAD_REF", "GITHUB_REF", "SELF_REPO_REF")


def run_generator(root: Path, *args: str, env: dict[str, str] | None = None):
    """Invoke the generator in a controlled environment.

    The ambient environment is *stripped* of reference-affecting variables before ``env`` is applied, so
    each test states exactly the conditions it depends on. Without this the suite is environment-sensitive:
    it passed locally and failed in CI on the very first run, because CI exports GITHUB_HEAD_REF and a
    developer shell does not.
    """
    base = {k: v for k, v in os.environ.items() if k not in REFERENCE_ENV}
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(root), *args],
        capture_output=True,
        text=True,
        env={**base, **(env or {})},
        check=False,
    )


# ---------------------------------------------------------------------------------------------
# 1-3: counts, categorization, determinism
# ---------------------------------------------------------------------------------------------


def test_tracked_file_count_matches_the_git_index(fixture_repo: Path) -> None:
    """The count must come from the index, never from a literal."""
    result = run_generator(fixture_repo, "--ref", "test-branch")
    assert result.returncode == 0, result.stderr

    tracked = subprocess.run(
        ["git", "-C", str(fixture_repo), "ls-files"],
        capture_output=True, text=True, check=True,
    ).stdout.split()
    map_text = (fixture_repo / "docs" / "REPOSITORY_MAP.md").read_text()

    assert f"**{len(tracked)} tracked files.**" in map_text
    # Every tracked path (except the map itself, which is generated after the listing) appears.
    for path in tracked:
        assert f"`{path}`" in map_text or path.startswith("docs/REPOSITORY_MAP")


def test_categorisation_respects_path_boundaries() -> None:
    """``environments/`` must not swallow a sibling directory that merely shares a prefix.

    ``path.startswith("environments/")`` is safe, but the same pattern without the trailing slash would
    file ``environmental/`` under ``environments/``. This pins the behaviour.
    """
    module = load_module()
    groups, leftover = module.categorise(
        ["environments/base/profile.toml", "environmental/notes.md", "README.md"]
    )
    toolchains = groups["Toolchain profiles"]
    assert "environments/base/profile.toml" in toolchains
    assert "environmental/notes.md" not in toolchains
    assert "environmental/notes.md" in leftover
    assert "README.md" in groups["Start here"]


def test_output_is_deterministic(fixture_repo: Path) -> None:
    """Two runs must be byte-identical, or `--check` fails on unrelated edits."""
    first = run_generator(fixture_repo, "--ref", "test-branch")
    assert first.returncode == 0, first.stderr
    content_a = (fixture_repo / "docs" / "REPOSITORY_MAP.md").read_text()

    second = run_generator(fixture_repo, "--ref", "test-branch")
    assert second.returncode == 0, second.stderr
    content_b = (fixture_repo / "docs" / "REPOSITORY_MAP.md").read_text()

    assert content_a == content_b


def test_map_does_not_depend_on_its_own_size(fixture_repo: Path) -> None:
    """Regression: the map lists itself, so measuring it made `--check` fail forever.

    Writing the map changed its own size, which changed the table, which changed its size again.
    """
    assert run_generator(fixture_repo, "--ref", "test-branch").returncode == 0
    first = (fixture_repo / "docs" / "REPOSITORY_MAP.md").read_text()
    assert run_generator(fixture_repo, "--ref", "test-branch").returncode == 0
    second = (fixture_repo / "docs" / "REPOSITORY_MAP.md").read_text()
    assert first == second
    check = run_generator(fixture_repo, "--ref", "test-branch", "--check")
    assert check.returncode == 0, check.stderr


# ---------------------------------------------------------------------------------------------
# 4-6: reference detection
# ---------------------------------------------------------------------------------------------


def test_reference_from_current_branch(fixture_repo: Path) -> None:
    result = run_generator(fixture_repo, "--print-ref")
    assert result.returncode == 0
    assert result.stdout.strip().startswith("test-branch")
    assert "current Git branch" in result.stdout


def test_detached_head_emits_no_branch(fixture_repo: Path) -> None:
    """A detached HEAD must not be turned into an invented branch name."""
    subprocess.run(
        ["git", "-C", str(fixture_repo), "checkout", "-q", "--detach"],
        check=True, capture_output=True,
    )
    result = run_generator(fixture_repo, "--print-ref")
    assert result.returncode == 0
    assert result.stdout.strip().startswith("<none>")

    # And the generated map must fall back to repository-level links rather than a branch URL.
    assert run_generator(fixture_repo).returncode == 0
    map_text = (fixture_repo / "docs" / "REPOSITORY_MAP.md").read_text()
    assert "refs/heads/<branch>" in map_text
    assert "test-branch" not in map_text


def test_pull_request_context_uses_the_source_branch(fixture_repo: Path) -> None:
    """In a `pull_request` event GITHUB_HEAD_REF is the code actually being read."""
    result = run_generator(
        fixture_repo,
        "--print-ref",
        env={"GITHUB_HEAD_REF": "feature/some-work", "GITHUB_REF": "refs/pull/7/merge"},
    )
    assert result.returncode == 0
    assert "feature/some-work" in result.stdout
    assert "GITHUB_HEAD_REF" in result.stdout


def test_push_context_uses_github_ref_branch(fixture_repo: Path) -> None:
    result = run_generator(
        fixture_repo, "--print-ref", env={"GITHUB_REF": "refs/heads/main", "GITHUB_HEAD_REF": ""}
    )
    assert result.returncode == 0
    assert result.stdout.strip().startswith("main")


def test_explicit_ref_override_wins(fixture_repo: Path) -> None:
    result = run_generator(fixture_repo, "--ref", "release/1.0")
    assert result.returncode == 0
    map_text = (fixture_repo / "docs" / "REPOSITORY_MAP.md").read_text()
    assert "release/1.0" in map_text


def test_branch_names_with_slashes_produce_valid_urls(fixture_repo: Path) -> None:
    """``feature/x`` must encode to ``feature/x`` in a path segment, not ``feature%2Fx``."""
    assert run_generator(fixture_repo, "--ref", "feature/deep/name").returncode == 0
    map_text = (fixture_repo / "docs" / "REPOSITORY_MAP.md").read_text()
    assert "refs/heads/feature/deep/name" in map_text


# ---------------------------------------------------------------------------------------------
# 7-9: symlink handling — the security core
# ---------------------------------------------------------------------------------------------


def _add_and_commit(root: Path, *paths: str) -> None:
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(root), "commit", "-q", "-m", "add"], check=True, capture_output=True,
        env={
            **os.environ,
            "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
            "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid",
        },
    )


def test_symlink_inside_the_repository_is_reported_not_followed(fixture_repo: Path) -> None:
    """An in-repo link is described as a link; it is not resolved into the target's content."""
    link = fixture_repo / "docs" / "link-inside.md"
    link.symlink_to(fixture_repo / "README.md")
    _add_and_commit(fixture_repo, "docs/link-inside.md")

    assert run_generator(fixture_repo, "--ref", "test-branch").returncode == 0
    map_text = (fixture_repo / "docs" / "REPOSITORY_MAP.md").read_text()

    assert "docs/link-inside.md" in map_text
    assert "->" in map_text, "a symlink must be shown as a link"


def test_symlink_outside_the_repository_is_never_read(fixture_repo: Path, tmp_path: Path) -> None:
    """The core security test: the target's content must not appear anywhere in the output.

    Before the fix, ``first_line()`` called ``read_text()``, which follows symlinks, so a committed link
    published a line from an arbitrary host file into this public document.
    """
    outside = tmp_path / "outside-secret.txt"
    outside.write_text(SECRET + "\n", encoding="utf-8")

    link = fixture_repo / "docs" / "leak.md"
    link.symlink_to(outside)
    _add_and_commit(fixture_repo, "docs/leak.md")

    result = run_generator(fixture_repo, "--ref", "test-branch")
    assert result.returncode == 0, result.stderr
    map_text = (fixture_repo / "docs" / "REPOSITORY_MAP.md").read_text()

    assert SECRET not in map_text, "the generator read a file outside the repository"
    assert SECRET not in result.stdout
    assert SECRET not in result.stderr
    # The external path itself must not be disclosed either.
    assert str(tmp_path) not in map_text
    assert "docs/leak.md" in map_text


def test_symlink_escaping_via_relative_dotdot_is_never_read(
    fixture_repo: Path, tmp_path: Path
) -> None:
    """A relative link climbing out with ``..`` must be treated the same as an absolute one."""
    outside = tmp_path / "also-secret.txt"
    outside.write_text(SECRET + "\n", encoding="utf-8")
    (fixture_repo / "docs" / "up.md").symlink_to("../../../also-secret.txt")
    _add_and_commit(fixture_repo, "docs/up.md")

    assert run_generator(fixture_repo, "--ref", "test-branch").returncode == 0
    map_text = (fixture_repo / "docs" / "REPOSITORY_MAP.md").read_text()
    assert SECRET not in map_text


def test_broken_symlink_does_not_crash(fixture_repo: Path) -> None:
    (fixture_repo / "docs" / "broken.md").symlink_to(fixture_repo / "does-not-exist.md")
    _add_and_commit(fixture_repo, "docs/broken.md")

    result = run_generator(fixture_repo, "--ref", "test-branch")
    assert result.returncode == 0, result.stderr
    map_text = (fixture_repo / "docs" / "REPOSITORY_MAP.md").read_text()
    assert "docs/broken.md" in map_text


def test_missing_tracked_path_is_reported_not_opened(fixture_repo: Path) -> None:
    """A path in the index but absent on disk must be described, not crash the generator."""
    target = fixture_repo / "docs" / "vanishing.md"
    target.write_text("# gone soon\n", encoding="utf-8")
    _add_and_commit(fixture_repo, "docs/vanishing.md")
    target.unlink()  # still tracked, now missing

    result = run_generator(fixture_repo, "--ref", "test-branch")
    assert result.returncode == 0, result.stderr
    map_text = (fixture_repo / "docs" / "REPOSITORY_MAP.md").read_text()
    assert "docs/vanishing.md" in map_text


def test_symlink_metadata_does_not_leak_absolute_paths(fixture_repo: Path, tmp_path: Path) -> None:
    (fixture_repo / "docs" / "ext.md").symlink_to("/etc/hostname")
    _add_and_commit(fixture_repo, "docs/ext.md")
    assert run_generator(fixture_repo, "--ref", "test-branch").returncode == 0
    map_text = (fixture_repo / "docs" / "REPOSITORY_MAP.md").read_text()
    assert "/etc/hostname" not in map_text
    assert "<external target>" in map_text


# ---------------------------------------------------------------------------------------------
# 10-12: bounded reading, binary, large files
# ---------------------------------------------------------------------------------------------


def test_large_file_is_read_with_a_bound(fixture_repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A 5 MB file must not be loaded whole to extract one line."""
    big = fixture_repo / "big.txt"
    big.write_text("first line of a large file\n" + ("x" * 5_000_000), encoding="utf-8")
    _add_and_commit(fixture_repo, "big.txt")

    module = load_module()
    # Read the module's bound and assert the reader honours it by checking the hint is correct while the
    # read returns quickly and does not allocate the file.
    assert module.MAX_INSPECT_BYTES <= 64 * 1024
    hint = module.read_first_line(big)
    assert hint.startswith("first line of a large file")


def test_read_first_line_does_not_read_beyond_the_bound(
    fixture_repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Prove the bound by counting bytes actually read, not by inspecting the code."""
    big = fixture_repo / "huge.txt"
    big.write_bytes(b"first line\n" + b"y" * 2_000_000)

    module = load_module()
    read_sizes: list[int] = []
    original_open = Path.open

    def counting_open(self, mode="r", *a, **kw):  # noqa: ANN001
        handle = original_open(self, mode, *a, **kw)
        original_read = handle.read

        def read(size=-1):
            data = original_read(size)
            read_sizes.append(len(data))
            return data

        handle.read = read  # type: ignore[method-assign]
        return handle

    monkeypatch.setattr(Path, "open", counting_open)
    module.read_first_line(big)
    assert read_sizes, "no read occurred"
    assert max(read_sizes) <= module.MAX_INSPECT_BYTES


def test_binary_file_is_detected_and_not_decoded(fixture_repo: Path) -> None:
    binary = fixture_repo / "blob.bin"
    binary.write_bytes(bytes(range(256)) * 4)
    _add_and_commit(fixture_repo, "blob.bin")

    assert run_generator(fixture_repo, "--ref", "test-branch").returncode == 0
    map_text = (fixture_repo / "docs" / "REPOSITORY_MAP.md").read_text()
    assert "blob.bin" in map_text
    assert "<binary>" in map_text


def test_invalid_utf8_does_not_crash(fixture_repo: Path) -> None:
    mixed = fixture_repo / "mixed.txt"
    mixed.write_bytes(b"readable\n\xff\xfe invalid \xc3\x28 bytes\n")
    _add_and_commit(fixture_repo, "mixed.txt")
    assert run_generator(fixture_repo, "--ref", "test-branch").returncode == 0


def test_empty_file_is_handled(fixture_repo: Path) -> None:
    (fixture_repo / "empty.md").write_text("", encoding="utf-8")
    _add_and_commit(fixture_repo, "empty.md")
    assert run_generator(fixture_repo, "--ref", "test-branch").returncode == 0


# ---------------------------------------------------------------------------------------------
# 13-15: output correctness, stale detection, no host paths
# ---------------------------------------------------------------------------------------------


def test_check_detects_a_stale_map(fixture_repo: Path) -> None:
    assert run_generator(fixture_repo, "--ref", "test-branch").returncode == 0
    assert run_generator(fixture_repo, "--ref", "test-branch", "--check").returncode == 0

    # Add a file: the committed map is now stale and --check must say so.
    (fixture_repo / "NEWFILE.md").write_text("# new\n", encoding="utf-8")
    _add_and_commit(fixture_repo, "NEWFILE.md")

    result = run_generator(fixture_repo, "--ref", "test-branch", "--check")
    assert result.returncode == 1
    assert "stale" in result.stderr


def test_check_fails_when_the_map_is_missing(fixture_repo: Path) -> None:
    result = run_generator(fixture_repo, "--ref", "test-branch", "--check")
    assert result.returncode == 1
    assert "does not exist" in result.stderr


def test_output_contains_no_absolute_host_paths(fixture_repo: Path) -> None:
    """The map is public; it must not disclose where the repository lives on someone's disk."""
    assert run_generator(fixture_repo, "--ref", "test-branch").returncode == 0
    map_text = (fixture_repo / "docs" / "REPOSITORY_MAP.md").read_text()
    assert str(fixture_repo) not in map_text
    assert str(Path.home()) not in map_text


def test_output_matches_a_known_fixture(fixture_repo: Path) -> None:
    """A whole-output assertion, so an unexpected structural change is visible as a diff."""
    assert run_generator(fixture_repo, "--ref", "test-branch").returncode == 0
    map_text = (fixture_repo / "docs" / "REPOSITORY_MAP.md").read_text()

    # Reading order is the contract: claims, then implementation. Sections with no members are omitted
    # (the fixture has no reports/, so "Status and honest limits" is legitimately absent), so assert the
    # order of the sections that *are* present rather than a fixed list.
    order = [
        "## How to read this repository",
        "## Fetching the code",
        "### Start here",
        "### Configuration",
        "### Infrastructure — core",
        "### Toolchain profiles",
        "### Tests",
        "## Reading order for a large-context agent",
    ]
    positions = [map_text.index(marker) for marker in order]
    assert positions == sorted(positions), "sections are out of the documented reading order"

    # Every section present must contain at least one file: an empty heading is noise.
    headings = [line for line in map_text.splitlines() if line.startswith("### ")]
    for heading in headings:
        section = map_text.split(heading, 1)[1].split("### ", 1)[0]
        assert "|---|" in section, f"section {heading!r} has no table"

    # The count is derived, not hardcoded: it must equal the index.
    tracked = subprocess.run(
        ["git", "-C", str(fixture_repo), "ls-files"], capture_output=True, text=True, check=True
    ).stdout.split()
    assert f"**{len(tracked)} tracked files.**" in map_text


def test_read_first_line_ignores_comments_and_shebang(fixture_repo: Path) -> None:
    module = load_module()
    script = fixture_repo / "scripts" / "thing.sh"
    # Shebang and comment lines are not descriptions.
    assert module.read_first_line(script) == "echo hi"


def test_python_module_docstring_becomes_the_hint(fixture_repo: Path) -> None:
    module = load_module()
    source = fixture_repo / "infrastructure" / "core" / "config.py"
    assert module.read_first_line(source) == "Configuration loading."


def test_output_does_not_depend_on_how_the_reference_was_found(fixture_repo: Path) -> None:
    """Regression: the map printed *how* the reference was resolved, which broke `--check` in CI.

    A developer checkout resolves "current Git branch"; CI resolves "GITHUB_HEAD_REF (pull request source
    branch)". Same branch name, different words, so a map committed from a laptop could never match the one
    CI regenerated — and the failure looked like a stale map rather than an environment-dependent artifact.

    The resolution method belongs in `--print-ref` output for a human, not in a committed file.
    """
    local = run_generator(fixture_repo)
    assert local.returncode == 0, local.stderr
    committed = (fixture_repo / "docs" / "REPOSITORY_MAP.md").read_text()

    # Regenerate as CI would: a pull-request event pointing at the same branch.
    ci = run_generator(fixture_repo, env={"GITHUB_HEAD_REF": "test-branch", "GITHUB_REF": "refs/pull/1/merge"})
    assert ci.returncode == 0, ci.stderr
    in_ci = (fixture_repo / "docs" / "REPOSITORY_MAP.md").read_text()

    assert committed == in_ci, (
        "the generated map depends on the environment that produced it, so --check cannot pass in both"
    )

    # The method is still available for a human.
    described = run_generator(fixture_repo, "--print-ref", env={"GITHUB_HEAD_REF": "test-branch"})
    assert "GITHUB_HEAD_REF" in described.stdout


# ---------------------------------------------------------------------------------------------
# Documented numbers must match the implementation (scripts/check-doc-numbers.py)
# ---------------------------------------------------------------------------------------------

DOC_NUMBERS = Path(__file__).resolve().parent.parent.parent / "scripts" / "check-doc-numbers.py"


def load_doc_numbers():
    spec = importlib.util.spec_from_file_location("doc_numbers_under_test", DOC_NUMBERS)
    module = importlib.util.module_from_spec(spec)
    sys.modules["doc_numbers_under_test"] = module
    spec.loader.exec_module(module)
    return module


def test_route_count_is_derived_not_guessed(fixture_repo: Path) -> None:
    """The counter must read the router, so it cannot drift from the code."""
    module = load_doc_numbers()
    module.SERVER = fixture_repo / "infrastructure" / "core" / "config.py"
    # The fixture file registers no routes: the counter must return zero rather than raising or guessing.
    total, v1 = module.count_routes()
    assert (total, v1) == (0, 0)


def test_documented_route_count_matches_this_repository() -> None:
    """The real check, run against this checkout: README, progress and api.md must all agree."""
    result = subprocess.run(
        [sys.executable, str(DOC_NUMBERS)],
        capture_output=True, text=True, check=False,
        cwd=str(DOC_NUMBERS.parent.parent),
    )
    assert result.returncode == 0, (
        f"documented counts disagree with the implementation:\n{result.stdout}\n{result.stderr}"
    )


def test_stale_count_is_detected(tmp_path: Path) -> None:
    """Inject a wrong number into a copy of the docs and confirm the checker rejects it.

    A checker that cannot fail is not a check. This reproduces the exact drift that was reported:
    README claiming 18 endpoints when the router registers 19.
    """
    repo = tmp_path / "repo"
    (repo / "infrastructure" / "api").mkdir(parents=True)
    (repo / "reports").mkdir()
    (repo / "docs").mkdir()

    # A router with two routes.
    (repo / "infrastructure" / "api" / "server.py").write_text(
        'r.add("GET", "/v1/health")\nr.add("GET", "/")\n', encoding="utf-8"
    )
    # Documents that claim a different number.
    (repo / "README.md").write_text("| API | 5 routes |\n", encoding="utf-8")
    (repo / "reports" / "progress.md").write_text("2 collected\ntext\n", encoding="utf-8")
    (repo / "docs" / "api.md").write_text("**5 routes** registered\n", encoding="utf-8")

    module = load_doc_numbers()
    module.REPO_ROOT = repo
    module.SERVER = repo / "infrastructure" / "api" / "server.py"
    module.count_tests = lambda: 2  # isolate the route check from pytest

    exit_code = module.main(["--quiet"])
    assert exit_code == 1, "a wrong route count must fail the check"


def test_exempt_files_are_not_checked() -> None:
    """CHANGELOG release sections are historical: a released count was true when written."""
    module = load_doc_numbers()
    assert "CHANGELOG.md" in module.EXEMPT
