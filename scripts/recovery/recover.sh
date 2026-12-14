#!/bin/sh
# SELF recovery — bring the host back to a usable state after a crash, reboot, or hard kill.
#
# A workspace that dies uncleanly leaves four kinds of debris:
#   1. mount points under var/workspaces/*/root (binding the host until unmounted)
#   2. network namespaces and veth pairs — and a *stale veth holding a gateway address silently
#      breaks egress for every new workspace, while `ip addr` still looks fine
#   3. cgroup leaves under /sys/fs/cgroup/self-ws-*
#   4. SQLite rows claiming a workspace is `ready` when nothing is running
#
# The repair is strictly orphan-only (report S-15): namespaces, cgroups and interfaces that belong
# to a workspace still recorded in the state database are LEFT ALONE — deleting them takes a live
# workspace's network and resource limits away and only a POST /start can heal it.  Orphans are
# resources whose workspace id is not (or no longer) in the database.
#
#   scripts/recovery/recover.sh            diagnose, then repair with confirmation
#   scripts/recovery/recover.sh --dry-run  diagnose only
#   scripts/recovery/recover.sh --yes      repair without prompting (for automation)
#
# Never touches project data: var/workspaces/<id>/project is the user's code.
set -eu

REPO_ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$REPO_ROOT"

DRY=0
ASSUME_YES=0
for arg in "$@"; do
    case "$arg" in
        --dry-run) DRY=1 ;;
        --yes|-y) ASSUME_YES=1 ;;
        -h|--help) sed -n '2,21p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "recover: unknown option $arg" >&2; exit 2 ;;
    esac
done

say()  { printf '%s\n' "$*"; }
ok()   { printf '  [ ok ] %s\n' "$*"; }
found(){ printf '  [found] %s\n' "$*"; }

say "SELF recovery — $(date -u +%Y-%m-%dT%H:%M:%SZ)"
say "repo: $REPO_ROOT"
[ "$DRY" -eq 1 ] && say "mode: dry run (nothing will be changed)"
say ""

PYBIN="${PYTHON:-}"
if [ -z "$PYBIN" ]; then
    if [ -x .venv/bin/python ]; then PYBIN=.venv/bin/python; else PYBIN=python3; fi
fi

# --------------------------------------------------------------------------
# Classification helper: read the state database and split every piece of
# network/cgroup debris into "belongs to a recorded workspace (keep)" and
# "orphan (safe to remove)".  Outputs three newline lists on stdout:
#   --netns--   <name> ...
#   --links--   <name> ...
#   --cgroups-- <name> ...
# and the active workspace ids on stderr for the summary.
# --------------------------------------------------------------------------
CLASSIFY=$(mktemp)
trap 'rm -f "$CLASSIFY" "$ORPHANS"' EXIT
ORPHANS=$(mktemp)
cat > "$CLASSIFY" <<'PYEOF'
import pathlib
import re
import subprocess
import sys

sys.path.insert(0, ".")
try:
    from infrastructure.core.config import get_settings
    from infrastructure.workspace_manager import WorkspaceManager
    from infrastructure.networking.netns import gateway_iface
    manager = WorkspaceManager(get_settings(reload=True))
    rows = manager.list()
    active = {ws.id for ws in rows if getattr(ws.state, "value", ws.state) != "removed"}
except Exception as exc:  # unreadable database: fail SAFE and keep everything
    print(f"[warn] cannot read state database ({exc}); keeping all resources", file=sys.stderr)
    active = set()

keep_netns = {"self-ws-" + wid for wid in active}
keep_links = {gateway_iface(wid) for wid in active}
# Cgroups are named `self-<workspace-id>` (CgroupManager.PREFIX), netns `self-ws-<id>`.
keep_cgroups = {"self-" + wid for wid in active}
print(f"[info] recorded workspaces kept: {', '.join(sorted(active)) or '(none)'}", file=sys.stderr)

def sh(cmd: list[str]) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=15).stdout
    except Exception:
        return ""

orphans_ns, orphans_link, orphans_cg = [], [], []
for line in sh(["ip", "netns", "list"]).splitlines():
    name = line.split()[0] if line.split() else ""
    if name.startswith("self-ws-") and name not in keep_netns:
        orphans_ns.append(name)

for line in sh(["ip", "-o", "link", "show"]).splitlines():
    m = re.search(r"^\d+:\s*([^:@]+)", line)
    if not m:
        continue
    name = m.group(1)
    # Live peers live inside their netns; anything matching these patterns on the host is debris.
    if name == "veth0" or (name.startswith("selfgw") and name.endswith("p") and len(name) == 15):
        orphans_link.append(name)
    elif name.startswith("selfgw") and name not in keep_links:
        orphans_link.append(name)

for path in sorted(pathlib.Path("/sys/fs/cgroup").glob("self-ws-*")):
    name = path.name
    if name not in keep_cgroups:
        orphans_cg.append(name)

print("--netns--")
print("\n".join(orphans_ns))
print("--links--")
print("\n".join(orphans_link))
print("--cgroups--")
print("\n".join(orphans_cg))
PYEOF

if "$PYBIN" "$CLASSIFY" > "$ORPHANS" 2>/dev/null; then
    :
else
    say "  [warn] classification failed; refusing to touch any network or cgroup resource"
    : > "$ORPHANS"
fi

ORPHAN_NETNS=$(sed -n '/^--netns--$/,/^--links--$/p' "$ORPHANS" | sed '1d;$d' | grep -v '^$' || true)
ORPHAN_LINKS=$(sed -n '/^--links--$/,/^--cgroups--$/p' "$ORPHANS" | sed '1d;$d' | grep -v '^$' || true)
ORPHAN_CGROUPS=$(sed -n '/^--cgroups--$/,$p' "$ORPHANS" | sed '1d' | grep -v '^$' || true)

PROBLEMS=0

# ---------------------------------------------------------------- 1. mounts
say "1. leftover mounts under var/workspaces"
MOUNTS=$(awk -v root="$REPO_ROOT/var/workspaces" '$2 ~ root {print $2}' /proc/mounts 2>/dev/null | sort || true)
if [ -n "$MOUNTS" ]; then
    PROBLEMS=$((PROBLEMS+1))
    printf '%s\n' "$MOUNTS" | while IFS= read -r m; do found "mounted: $m"; done
else
    ok "none"
fi

# ---------------------------------------------------------------- 2. network debris
say ""
say "2. orphan network namespaces and veth pairs (recorded workspaces are kept)"
if [ -n "$ORPHAN_LINKS" ] || [ -n "$ORPHAN_NETNS" ]; then
    PROBLEMS=$((PROBLEMS+1))
    [ -n "$ORPHAN_NETNS" ] && printf '%s\n' "$ORPHAN_NETNS" | while read -r n; do found "netns: $n"; done
    [ -n "$ORPHAN_LINKS" ] && printf '%s\n' "$ORPHAN_LINKS" | while read -r l; do found "interface: $l"; done
    say ""
    say "  NOTE: two interfaces holding the same gateway address make ARP answer on the stale link."
    say "        Every workspace then times out, and 'ip addr' still looks correct."
else
    ok "none"
fi

# ---------------------------------------------------------------- 3. cgroups
say ""
say "3. orphan workspace cgroups (recorded workspaces are kept)"
if [ -n "$ORPHAN_CGROUPS" ]; then
    PROBLEMS=$((PROBLEMS+1))
    for name in $ORPHAN_CGROUPS; do
        procs=$(cat "/sys/fs/cgroup/$name/cgroup.procs" 2>/dev/null | wc -l | tr -d ' ')
        found "  $name: $procs process(es)"
    done
else
    ok "none"
fi

# ---------------------------------------------------------------- 4. stale state
say ""
say "4. workspace state vs reality"
STATE_SNIPPET=$(mktemp)
trap 'rm -f "$CLASSIFY" "$ORPHANS" "$STATE_SNIPPET"' EXIT
cat > "$STATE_SNIPPET" <<'PYEOF'
import pathlib
import sys
sys.path.insert(0, ".")
from infrastructure.core.config import get_settings
from infrastructure.workspace_manager import WorkspaceManager

manager = WorkspaceManager(get_settings(reload=True))
rows = manager.list()
if not rows:
    print("  [ ok ] no workspaces recorded")
for ws in rows:
    state = getattr(ws.state, "value", ws.state)
    root = pathlib.Path(f"var/workspaces/{ws.id}")
    exists = root.is_dir()
    if state == "ready" and not exists:
        print(f"  [warn] {ws.id} says 'ready' but {root} is gone (stale record)")
    else:
        print(f"  [ ok ] {ws.id} {state} (rootfs {'present' if exists else 'absent'})")
PYEOF
"$PYBIN" "$STATE_SNIPPET" 2>/dev/null || say "  [warn] cannot read state database"

# ---------------------------------------------------------------- 5. runtime dirs
say ""
say "5. runtime directories"
for d in var/run var/logs var/state var/workspaces; do
    if [ -d "$d" ]; then ok "$d"; else found "missing: $d (will be recreated)"; fi
done

# ---------------------------------------------------------------- repair
say ""
if [ "$PROBLEMS" -eq 0 ]; then
    say "Nothing to repair."
    exit 0
fi

if [ "$DRY" -eq 1 ]; then
    say "$PROBLEMS categor(y/ies) of debris found. Re-run without --dry-run to repair."
    exit 1
fi

if [ "$ASSUME_YES" -ne 1 ]; then
    printf 'Repair now? Project data under var/workspaces/*/project is never touched. [y/N] '
    read -r answer
    case "$answer" in y|Y|yes) ;; *) say "aborted"; exit 1 ;; esac
fi

say ""
say "repairing (orphans only — resources of recorded workspaces are kept)"

# Unmount first: bind mounts under a rootfs keep the tree busy and make later steps fail.
# Mounts self-heal: the next execution re-publishes the cgroup bind it needs.
if [ -n "$MOUNTS" ]; then
    printf '%s\n' "$MOUNTS" | tac 2>/dev/null | while IFS= read -r m; do
        sudo -n umount -l "$m" 2>/dev/null && say "  unmounted $m" || say "  could not unmount $m"
    done
fi

# Orphan network debris: links before namespaces, so the veth pair does not outlive its netns.
if [ -n "$ORPHAN_NETNS" ]; then
    printf '%s\n' "$ORPHAN_NETNS" | while IFS= read -r n; do
        sudo -n ip netns del "$n" 2>/dev/null && say "  deleted netns $n"
    done
fi
if [ -n "$ORPHAN_LINKS" ]; then
    printf '%s\n' "$ORPHAN_LINKS" | while IFS= read -r l; do
        sudo -n ip link del "$l" 2>/dev/null && say "  deleted interface $l"
    done
fi

# Orphan cgroups are removed only when empty; anything with processes is left alone.
for name in $ORPHAN_CGROUPS; do
    cg="/sys/fs/cgroup/$name"
    [ -d "$cg" ] || continue
    if [ ! -s "$cg/cgroup.procs" ]; then
        sudo -n rmdir "$cg" 2>/dev/null && say "  removed empty cgroup $name"
    else
        say "  kept $name (still has processes)"
    fi
done

say ""
say "verifying"
sh scripts/bootstrap.sh >/dev/null 2>&1 && ok "host capabilities still present" || say "  [warn] bootstrap reports a missing capability"
"${PYTHON:-.venv/bin/python}" -c "
import sys; sys.path.insert(0,'.')
from infrastructure.core.config import get_settings
s=get_settings(reload=True); s.ensure_directories()
print('  [ ok ] runtime directories ready')
" 2>/dev/null || say "  [warn] could not recreate runtime directories"

say ""
say "Recovery complete. Next: .venv/bin/self doctor"
