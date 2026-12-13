#!/bin/sh
# SELF recovery — bring the host back to a usable state after a crash, reboot, or hard kill.
#
# A workspace that dies uncleanly leaves three kinds of debris:
#   1. mount points under var/workspaces/*/root (binding the host until unmounted)
#   2. network namespaces and veth pairs (selfgw* / veth0) — and a *stale veth holding a gateway
#      address silently breaks egress for every new workspace, while `ip addr` still looks fine
#   3. SQLite rows claiming a workspace is `ready` when nothing is running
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
        -h|--help) sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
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
say "2. network namespaces and veth pairs"
STRAY_LINKS=$(ip -o link show 2>/dev/null | grep -oE 'selfgw[a-z0-9]+' | sort -u || true)
STRAY_NETNS=$(ip netns list 2>/dev/null | awk '{print $1}' | grep -E '^self-ws-' | sort -u || true)
if [ -n "$STRAY_LINKS" ] || [ -n "$STRAY_NETNS" ]; then
    PROBLEMS=$((PROBLEMS+1))
    [ -n "$STRAY_LINKS" ] && printf '%s\n' "$STRAY_LINKS" | while read -r l; do found "interface: $l"; done
    [ -n "$STRAY_NETNS" ] && printf '%s\n' "$STRAY_NETNS" | while read -r n; do found "netns: $n"; done
    say ""
    say "  NOTE: two interfaces holding the same gateway address make ARP answer on the stale link."
    say "        Every workspace then times out, and 'ip addr' still looks correct."
else
    ok "none"
fi

# ---------------------------------------------------------------- 3. cgroups
say ""
say "3. workspace cgroups"
CGROUPS=$(ls -d /sys/fs/cgroup/self-ws-* 2>/dev/null | wc -l | tr -d ' ')
if [ "$CGROUPS" -gt 0 ]; then
    # Counted here, outside any pipeline: a counter incremented inside `cmd | while` lives in a
    # subshell and is thrown away, which previously made the script announce "Nothing to repair"
    # while printing four leftover cgroups.
    PROBLEMS=$((PROBLEMS+1))
    found "$CGROUPS cgroup(s) under /sys/fs/cgroup"
    for cg in /sys/fs/cgroup/self-ws-*; do
        [ -d "$cg" ] || continue
        procs=$(cat "$cg/cgroup.procs" 2>/dev/null | wc -l | tr -d ' ')
        found "  $(basename "$cg"): $procs process(es)"
    done
else
    ok "none"
fi

# ---------------------------------------------------------------- 4. stale state
say ""
say "4. workspace state vs reality"
PYBIN="${PYTHON:-}"
if [ -z "$PYBIN" ]; then
    if [ -x .venv/bin/python ]; then PYBIN=.venv/bin/python; else PYBIN=python3; fi
fi
STATE_SNIPPET=$(mktemp)
trap 'rm -f "$STATE_SNIPPET"' EXIT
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

# ---------------------------------------------------------------- 5. served tokens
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
say "repairing"

# Unmount first: bind mounts under a rootfs keep the tree busy and make later steps fail.
if [ -n "$MOUNTS" ]; then
    printf '%s\n' "$MOUNTS" | tac 2>/dev/null | while IFS= read -r m; do
        sudo -n umount -l "$m" 2>/dev/null && say "  unmounted $m" || say "  could not unmount $m"
    done
fi

# Network debris: links before namespaces, so the veth pair does not outlive its netns.
if [ -n "$STRAY_NETNS" ]; then
    printf '%s\n' "$STRAY_NETNS" | while IFS= read -r n; do
        sudo -n ip netns del "$n" 2>/dev/null && say "  deleted netns $n"
    done
fi
if [ -n "$STRAY_LINKS" ]; then
    printf '%s\n' "$STRAY_LINKS" | while IFS= read -r l; do
        sudo -n ip link del "$l" 2>/dev/null && say "  deleted interface $l"
    done
fi
# A stray veth0 can hold a gateway address the same way a selfgw* can.
if ip -o link show veth0 >/dev/null 2>&1; then
    sudo -n ip link del veth0 2>/dev/null && say "  deleted stray veth0"
fi

# Empty workspace cgroups are safe to remove; non-empty ones are left alone and reported.
for cg in /sys/fs/cgroup/self-ws-*; do
    [ -d "$cg" ] || continue
    if [ ! -s "$cg/cgroup.procs" ]; then
        sudo -n rmdir "$cg" 2>/dev/null && say "  removed empty cgroup $(basename "$cg")"
    else
        say "  kept $(basename "$cg") (still has processes)"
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
