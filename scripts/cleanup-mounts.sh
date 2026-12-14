#!/bin/sh
# self-cleanup — unmount and remove leftover sandbox state.
#
# Sandboxes normally clean up after themselves (the entry script runs inside a private mount
# namespace, so its mounts disappear with the namespace).  This script exists for crash recovery:
# a sandbox killed with SIGKILL can leave mounts behind if it was launched in a degraded mode, and
# an orphaned network namespace or cgroup can outlive its workspace.
#
# It only ever touches:
#   * mounts whose target is under <repo>/var/workspaces
#   * network namespaces named self-*
#   * cgroups named self-*
#
# Usage: scripts/cleanup-mounts.sh [--dry-run]
set -eu

REPO=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
STATE="${SELF_STATE_DIR:-$REPO/var}"
DRY_RUN=0
[ "${1:-}" = "--dry-run" ] && DRY_RUN=1

SUDO=""
[ "$(id -u)" -eq 0 ] || SUDO="sudo -n"

run() {
    if [ "$DRY_RUN" = "1" ]; then
        echo "would run: $*"
    else
        # shellcheck disable=SC2086
        $SUDO "$@" 2>/dev/null || true
    fi
}

echo "== leftovers under $STATE =="

# 1. Unmount, deepest first, everything under the state directory.
if [ -d "$STATE" ]; then
    grep -o "[^ ]*${STATE}[^ ]*" /proc/mounts 2>/dev/null \
        | awk '{ print length, $0 }' | sort -rn | cut -d' ' -f2- \
        | while read -r target; do
            [ -n "$target" ] || continue
            echo "unmounting $target"
            run umount -l "$target"
        done
fi

# 2. Orphaned network namespaces created by SELF.
if command -v ip >/dev/null 2>&1; then
    for ns in $(ip netns list 2>/dev/null | awk '{print $1}' | grep '^self-' || true); do
        echo "deleting netns $ns"
        run ip netns del "$ns"
    done
fi

# 3. Orphaned cgroups created by SELF.
if [ -d /sys/fs/cgroup ]; then
    for cg in /sys/fs/cgroup/self-*; do
        [ -d "$cg" ] || continue
        echo "killing cgroup $cg"
        [ "$DRY_RUN" = "1" ] || { $SUDO sh -c "echo 1 > '$cg/cgroup.kill'" 2>/dev/null || true; }
        run rmdir "$cg"
    done
fi

# 4. Remove stale sandbox rootfs directories (never project/ or logs/).
if [ -d "$STATE/workspaces" ]; then
    for ws in "$STATE/workspaces"/*; do
        [ -d "$ws/root" ] || continue
        if ! grep -q "$ws/root" /proc/mounts 2>/dev/null; then
            echo "removing disposable rootfs $ws/root"
            if [ "$DRY_RUN" = "1" ]; then
                echo "would remove $ws/root"
            else
                $SUDO rm -rf "$ws/root" 2>/dev/null || true
            fi
        fi
    done
fi

echo "== done =="
