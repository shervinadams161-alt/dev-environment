#!/bin/sh
# Run SELF's test suite.
#
#   scripts/run-tests.sh              unit tests only (no root, no network — always safe)
#   scripts/run-tests.sh --all        also run privileged integration tests (needs sudo)
#   scripts/run-tests.sh --verbose    show each test name
#
# Privileged tests create cgroups, namespaces and veth pairs, so they are skipped unless explicitly
# requested. A green default run therefore never implies root-level verification that did not happen.
set -eu

REPO_ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
cd "$REPO_ROOT"

PYTHON=.venv/bin/python
if [ ! -x "$PYTHON" ]; then
    echo "run-tests: .venv not found; run 'scripts/install.sh --dev' first" >&2
    exit 1
fi

MODE=unit
VERBOSE=""
for arg in "$@"; do
    case "$arg" in
        --all) MODE=all ;;
        --verbose|-v) VERBOSE="-v" ;;
        -h|--help) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "run-tests: unknown option $arg" >&2; exit 2 ;;
    esac
done

if [ "$MODE" = "all" ]; then
    if ! sudo -n true 2>/dev/null; then
        echo "run-tests: --all needs passwordless sudo" >&2
        exit 1
    fi
    export SELF_TEST_PRIVILEGED=1
fi

# shellcheck disable=SC2086
exec "$PYTHON" -m pytest tests/ -q $VERBOSE
