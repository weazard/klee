#!/bin/bash
# Klee - Steam-specific integration tests
set -e

KLEE="${KLEE:-./klee}"
PASS=0
FAIL=0

pass() { PASS=$((PASS + 1)); echo "  PASS: $1"; }
fail() { FAIL=$((FAIL + 1)); echo "  FAIL: $1"; }

echo "=== Steam Compatibility Tests ==="

# Test: pressure-vessel-like command line
echo "--- pressure-vessel compatibility ---"
output=$($KLEE \
    --unshare-all --share-net \
    --uid 0 --gid 0 \
    --ro-bind / / \
    --tmpfs /tmp \
    --proc /proc \
    --dev /dev \
    --die-with-parent \
    --new-session \
    -- /usr/bin/id 2>/dev/null || true)

if echo "$output" | grep -q "uid=0"; then
    pass "pressure-vessel cmdline"
else
    fail "pressure-vessel cmdline (got: $output)"
fi

echo "--- Steam and Zypak mount views ---"
if command -v python3 >/dev/null 2>&1; then
    if python3 "$(dirname "$0")/test_compat_mounts.py" "$KLEE"; then
        pass "runtime symlinks, Steam shared memory and Zypak child mounts"
    else
        fail "Steam and Zypak mount views"
    fi
else
    echo "  SKIP: python3 unavailable (compatibility mount tests)"
fi

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
exit $FAIL
