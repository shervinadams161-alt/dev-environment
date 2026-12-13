#!/bin/sh
# SELF bootstrap — inspect first, decide second, change nothing by default.
#
# This is the script the repository should be judged by before anything is installed. It answers one
# question honestly: *can SELF run on this host, and if not, which capability is missing and why?*
#
#   scripts/bootstrap.sh            inspect and report (read-only)
#   scripts/bootstrap.sh --json     machine-readable report
#
# Exit codes: 0 all required capabilities present, 1 something required is missing, 2 usage.
#
# It deliberately does NOT install anything. Installation is `scripts/install.sh`; the two are separate
# because "what is possible here" and "what I did to this machine" are different claims, and conflating
# them is how a setup script becomes an irreversible surprise.
set -eu

REPO_ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
cd "$REPO_ROOT"

JSON=0
for arg in "$@"; do
    case "$arg" in
        --json) JSON=1 ;;
        -h|--help) sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "bootstrap: unknown option $arg" >&2; exit 2 ;;
    esac
done

py() { "${PYTHON:-python3}" "$@"; }

if [ "$JSON" -eq 1 ]; then
    exec "${PYTHON:-python3}" - <<'PY'
import json, os, platform, shutil, subprocess, sys
sys.path.insert(0, ".")
from infrastructure.core.config import get_settings
from infrastructure.core.environment import probe_host

caps = probe_host()
settings = get_settings(reload=True)
report = {
    "host": {
        "os": platform.platform(),
        "kernel": platform.release(),
        "python": platform.python_version(),
        "cpu_count": os.cpu_count(),
        "mem_mb": _mem_mb() if (_mem_mb := (lambda: int(open("/proc/meminfo").readline().split()[1]) // 1024))() else None,
        "disk_free_gb": round(shutil.disk_usage(".").free / 1e9, 1),
    },
    "capabilities": {k: bool(v) for k, v in caps.items()},
    "paths": {k: str(v) for k, v in getattr(settings.paths, "__dict__", {}).items()} or None,
}
print(json.dumps(report, indent=2, default=str))
PY
fi

say()  { printf '%s\n' "$*"; }
ok()   { printf '  [ ok ] %s\n' "$*"; }
no()   { printf '  [ -- ] %s\n' "$*"; }
warn() { printf '  [warn] %s\n' "$*"; }

MISSING=0
say "SELF bootstrap — inspecting only, changing nothing"
say "repo: $REPO_ROOT"
say ""

say "repository"
if [ -d .git ]; then
    BRANCH=$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo "?")
    COMMITS=$(git rev-list --count HEAD 2>/dev/null || echo 0)
    DIRTY=$(git status --porcelain 2>/dev/null | wc -l | tr -d ' ')
    ok "git: branch $BRANCH, $COMMITS commit(s), $DIRTY uncommitted file(s)"
else
    no "not a git repository"
fi
TRACKED=$(git ls-files 2>/dev/null | wc -l | tr -d ' ')
ok "$TRACKED tracked file(s)"

say ""
say "host"
ok "$(uname -sr) · $(nproc) cpu · $(free -m | awk '/Mem:/{print $2}') MB RAM · $(df -h . | tail -1 | awk '{print $4}') free"
if [ -r /proc/meminfo ] && [ "$(free -m | awk '/Swap:/{print $2}')" = "0" ]; then
    warn "no swap: a runaway workspace will trigger the OOM killer, not paging"
fi

say ""
say "required capabilities"
check() {
    label=$1; shift
    if "$@" >/dev/null 2>&1; then ok "$label"; else no "$label"; MISSING=$((MISSING+1)); fi
}

if [ -f /sys/fs/cgroup/cgroup.controllers ]; then
    ok "cgroup v2 unified hierarchy"
    ok "controllers: $(tr '\n' ' ' < /sys/fs/cgroup/cgroup.controllers)"
else
    no "cgroup v2 (resource limits impossible)"
    MISSING=$((MISSING+1))
fi

check "mount namespace"  sh -c '[ -r /proc/self/ns/mnt ]'
check "pid namespace"    sh -c '[ -r /proc/self/ns/pid ]'
check "net namespace"    sh -c '[ -r /proc/self/ns/net ]'
check "unshare binary"   command -v unshare
check "iproute2 (ip)"    command -v ip

if [ -f /sys/kernel/security/lsm ] && grep -q landlock /sys/kernel/security/lsm 2>/dev/null; then
    ok "landlock in active LSM list"
else
    warn "landlock not confirmed (filesystem rules skipped; namespaces still apply)"
fi

if [ "$(id -u)" -eq 0 ]; then
    ok "running as root"
elif sudo -n true 2>/dev/null; then
    ok "passwordless sudo (needed for cgroups and veth)"
else
    warn "no passwordless sudo: workspace creation needs it (documented requirement)"
fi

say ""
say "sandbox technologies"
for t in docker podman runsc firecracker; do
    if command -v "$t" >/dev/null 2>&1; then ok "$t present"; else no "$t absent"; fi
done
if [ -e /dev/kvm ]; then ok "/dev/kvm present (microVM possible)"; else no "/dev/kvm absent (no Firecracker)"; fi

say ""
say "toolchains detected on host"
for t in python3 node npm go cargo rustc gcc g++ javac dotnet php ruby sqlite3 git; do
    if command -v "$t" >/dev/null 2>&1; then
        ok "$t $(command -v "$t")"
    else
        no "$t"
    fi
done

say ""
say "python runtime"
PY_VERSION=$(py -c 'import sys;print("%d.%d.%d"%sys.version_info[:3])' 2>/dev/null || echo "missing")
if [ "$PY_VERSION" = "missing" ]; then
    no "python3 not found"; MISSING=$((MISSING+1))
else
    ok "python $PY_VERSION"
    if py -c 'import sys;raise SystemExit(0 if sys.version_info[:2]>=(3,11) else 1)' 2>/dev/null; then
        ok "version >= 3.11 (tomllib)"
    else
        no "python >= 3.11 required (tomllib); found $PY_VERSION"; MISSING=$((MISSING+1))
    fi
fi

say ""
say "configuration"
if [ -f configs/self.toml ]; then ok "configs/self.toml"; else no "configs/self.toml missing"; MISSING=$((MISSING+1)); fi
if [ -f configs/egress-allowlist.toml ]; then ok "configs/egress-allowlist.toml"; else no "egress allowlist missing"; MISSING=$((MISSING+1)); fi
PROFILES=$(ls -d environments/*/profile.toml 2>/dev/null | wc -l | tr -d ' ')
ok "$PROFILES toolchain profile(s)"

say ""
say "verdict"
if [ "$MISSING" -ne 0 ]; then
    say "  $MISSING required capability/capabilities missing — SELF cannot run fully here."
    say "  See docs/operations.md §9 for what needs privileges and why."
    exit 1
fi
say "  All required capabilities present."
say "  Next: scripts/install.sh --dev && scripts/run-tests.sh"
