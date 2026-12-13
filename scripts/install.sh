#!/bin/sh
# SELF installer.
#
# Reproducible by construction: the runtime needs no packages, so installing SELF is mostly about
# creating directories and verifying that the kernel features it depends on are actually present.
# This script tells you what is missing instead of failing later at the first workspace creation.
#
#   scripts/install.sh            install (checks only, no downloads)
#   scripts/install.sh --dev      also create .venv and install test requirements
#   scripts/install.sh --browser  also provision the Chromium runtime (~256 MB, needs npm)
#   scripts/install.sh --check    verify prerequisites and exit; change nothing
#
# Exit codes: 0 ok, 1 a required capability is missing, 2 usage.
set -eu

REPO_ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
cd "$REPO_ROOT"

DEV=0
BROWSER=0
CHECK_ONLY=0
for arg in "$@"; do
    case "$arg" in
        --dev) DEV=1 ;;
        --browser) BROWSER=1 ;;
        --check) CHECK_ONLY=1 ;;
        -h|--help) sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "install: unknown option $arg" >&2; exit 2 ;;
    esac
done

say()  { printf '%s\n' "$*"; }
ok()   { printf '  [ ok ] %s\n' "$*"; }
warn() { printf '  [warn] %s\n' "$*"; }
fail() { printf '  [FAIL] %s\n' "$*"; }

MISSING=0

say "SELF installer — $(date -u +%Y-%m-%dT%H:%M:%SZ)"
say "repo: $REPO_ROOT"
say ""

# ---------------------------------------------------------------- Python
say "python"
PYTHON=${PYTHON:-python3}
if ! command -v "$PYTHON" >/dev/null 2>&1; then
    fail "python3 not found"
    exit 1
fi
PY_VERSION=$("$PYTHON" -c 'import sys;print("%d.%d"%sys.version_info[:2])')
ok "python $PY_VERSION at $(command -v "$PYTHON")"
if "$PYTHON" -c 'import sys; raise SystemExit(0 if sys.version_info[:2] >= (3,11) else 1)'; then
    ok "version >= 3.11"
else
    # tomllib is 3.11+. This is a real requirement, not a preference.
    fail "python >= 3.11 required (tomllib); found $PY_VERSION"
    MISSING=1
fi

# ---------------------------------------------------------------- kernel features
say ""
say "kernel"
if [ -f /sys/fs/cgroup/cgroup.controllers ]; then
    CONTROLLERS=$(tr '\n' ' ' < /sys/fs/cgroup/cgroup.controllers)
    ok "cgroup v2 ($CONTROLLERS)"
else
    fail "cgroup v2 not available at /sys/fs/cgroup/cgroup.controllers"
    MISSING=1
fi
if [ -r /proc/self/ns/net ] && [ -r /proc/self/ns/mnt ] && [ -r /proc/self/ns/pid ]; then
    ok "namespaces (net, mnt, pid)"
else
    fail "namespace support missing"
    MISSING=1
fi
if [ -f /sys/kernel/security/lsm ] && grep -q landlock /sys/kernel/security/lsm 2>/dev/null; then
    ok "landlock is in the active LSM list"
else
    warn "landlock not confirmed active (filesystem rules will be skipped, namespaces still apply)"
fi

# Privileges: SELF creates cgroups and veth pairs through sudo -n, never as root itself.
if [ "$(id -u)" -eq 0 ]; then
    ok "running as root (workspace payload still runs as an unprivileged uid)"
elif sudo -n true 2>/dev/null; then
    ok "passwordless sudo available (needed for cgroups and veth)"
else
    warn "no passwordless sudo: workspace creation will need it. Documented in docs/operations.md"
fi

# ---------------------------------------------------------------- directories
say ""
say "layout"
if [ "$CHECK_ONLY" -eq 1 ]; then
    ok "--check requested; not creating anything"
else
    "$PYTHON" - <<'PY'
import sys, pathlib
sys.path.insert(0, ".")
from infrastructure.core.config import get_settings
settings = get_settings(reload=True)
settings.ensure_directories()
for name in ("workspaces", "images", "artifacts", "snapshots", "logs", "run", "env_dir"):
    print(f"  [ ok ] {name}: {getattr(settings.paths, name)}")
PY
fi

# ---------------------------------------------------------------- config sanity
say ""
say "configuration"
if [ -f configs/self.toml ]; then
    ok "configs/self.toml"
else
    fail "configs/self.toml missing"
    MISSING=1
fi
if [ -f configs/egress-allowlist.toml ]; then
    ok "configs/egress-allowlist.toml"
else
    fail "configs/egress-allowlist.toml missing"
    MISSING=1
fi
PROFILE_COUNT=$(ls -d environments/*/profile.toml 2>/dev/null | wc -l | tr -d ' ')
if [ "$PROFILE_COUNT" -gt 0 ]; then
    ok "$PROFILE_COUNT toolchain profile(s)"
else
    warn "no environments/*/profile.toml found"
fi

# ---------------------------------------------------------------- dev / browser
if [ "$DEV" -eq 1 ] && [ "$CHECK_ONLY" -eq 0 ]; then
    say ""
    say "development environment"
    if [ -x .venv/bin/python ]; then
        ok ".venv already exists"
    else
        "$PYTHON" -m venv .venv
        ok "created .venv"
    fi
    # Never install into the system interpreter: PEP 668 marks it externally managed, and that
    # protection is correct.
    .venv/bin/pip install --quiet --disable-pip-version-check -r requirements-dev.txt
    ok "installed requirements-dev.txt"
    # A console script rather than a `cd`-dependent `python -m`: `self` works from any directory.
    cat > .venv/bin/self <<'LAUNCHER'
#!/bin/sh
# Generated by scripts/install.sh — runs SELF with the project's interpreter and repo root.
set -eu
REPO_ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$REPO_ROOT"
exec "$REPO_ROOT/.venv/bin/python" -m infrastructure.api.cli "$@"
LAUNCHER
    chmod +x .venv/bin/self
    ok "installed .venv/bin/self"
fi

if [ "$BROWSER" -eq 1 ] && [ "$CHECK_ONLY" -eq 0 ]; then
    say ""
    say "browser runtime"
    if ! command -v npm >/dev/null 2>&1; then
        warn "npm not found; run 'self browser' later or install Node"
    else
        "$PYTHON" - <<'PY'
import sys
sys.path.insert(0, ".")
from infrastructure.browser.provision import install
from infrastructure.core.config import get_settings
settings = get_settings(reload=True)
result = install(settings.paths.images)
print(f"  [{'ok' if result.present else 'warn'}] browser provisioned: {result.present} "
      f"({result.executable or result.reason})")
PY
    fi
fi

# ---------------------------------------------------------------- verdict
say ""
if [ "$MISSING" -ne 0 ]; then
    say "install: some required capabilities are missing (see [FAIL] above)"
    exit 1
fi
say "install: prerequisites satisfied"
if [ "$CHECK_ONLY" -eq 0 ]; then
    say ""
    say "next steps:"
    say "  scripts/run-tests.sh          run the test suite"
    if [ -x .venv/bin/self ]; then
        say "  .venv/bin/self serve          start the API (8420) and metrics (9464)"
        say "  .venv/bin/self doctor         check every subsystem"
    else
        say "  scripts/self serve            start the API (8420) and metrics (9464)"
        say "  scripts/self doctor           check every subsystem"
    fi
fi
