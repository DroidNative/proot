#!/usr/bin/env bash
# Test of the clone3 refusal (syscall/enter.c): guests get ENOSYS, so the
# C library creates threads with clone(2), and pthread_create still gives
# real threads. Guards against kernels whose clone3 ignores its arguments.
#
# Usage: tests/droidnative/clone3.sh <build dir>
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
B="$(mkdir -p "${1:?build dir}" && cd "$1" && pwd)"

"$HERE/build-host.sh" "$B" >/dev/null 2>&1 || { echo "build failed"; exit 1; }
PROOT="$B/proot/src/proot"
export PROOT_TMP_DIR="$B/tmp"
mkdir -p "$PROOT_TMP_DIR"
cc -O1 -pthread -o "$B/clone3-thread" "$HERE/clone3-thread.c" || { echo "test build failed"; exit 1; }

fails=0
check() {   # $1 = name, $2 = output, $3 = expected substring
    if printf '%s' "$2" | grep -qF -- "$3"; then
        echo "ok   $1"
    else
        echo "FAIL $1"; printf '%s\n' "$2" | head -20 | sed 's/^/     /'
        fails=$((fails + 1))
    fi
}

out="$(timeout 60 "$PROOT" -r / "$B/clone3-thread" 2>&1)"
check "clone3 refused" "$out" "clone3: Function not implemented"
check "threads" "$out" "thread group shared, fd table shared"

echo "$fails failed"
[ "$fails" -eq 0 ]
