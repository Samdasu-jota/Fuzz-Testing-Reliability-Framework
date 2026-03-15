#!/usr/bin/env bash
# run_all_sanitizers.sh — Build and run tests under all sanitizer configurations.
#
# Runs:
#   1. ASan + UBSan build (catches memory bugs and UB in unit tests)
#   2. MSan build (catches use of uninitialized memory)
#   3. clang-tidy static analysis
#
# Usage:
#   ./scripts/run_all_sanitizers.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$SCRIPT_DIR/.."

PASS=0
FAIL=0

run_preset() {
    local preset="$1"
    local description="$2"

    echo ""
    echo "========================================"
    echo "[$preset] $description"
    echo "========================================"

    local build_dir="$ROOT/build/$preset"

    if cmake --preset "$preset" -S "$ROOT" -B "$build_dir" 2>&1 | tail -3 &&
       cmake --build "$build_dir" --parallel "$(nproc 2>/dev/null || sysctl -n hw.ncpu)" 2>&1 | tail -5; then

        # Run tests
        if cd "$build_dir" && ctest --output-on-failure; then
            echo "[$preset] PASS"
            PASS=$((PASS + 1))
        else
            echo "[$preset] FAIL (tests failed)"
            FAIL=$((FAIL + 1))
        fi
    else
        echo "[$preset] FAIL (build failed)"
        FAIL=$((FAIL + 1))
    fi
}

# 1. ASan + UBSan
ASAN_OPTIONS="detect_leaks=1:halt_on_error=1:abort_on_error=1" \
UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1" \
run_preset "asan" "AddressSanitizer + UndefinedBehaviorSanitizer"

# 2. MSan (separate from ASan — they conflict)
run_preset "msan" "MemorySanitizer"

# 3. clang-tidy static analysis
echo ""
echo "========================================"
echo "[tidy] clang-tidy static analysis"
echo "========================================"
if cmake --preset tidy -S "$ROOT" -B "$ROOT/build/tidy" 2>&1 | tail -3 &&
   cmake --build "$ROOT/build/tidy" --parallel "$(nproc 2>/dev/null || sysctl -n hw.ncpu)" 2>&1 | tail -10; then
    echo "[tidy] PASS (no errors-as-errors violations)"
    PASS=$((PASS + 1))
else
    echo "[tidy] FAIL"
    FAIL=$((FAIL + 1))
fi

echo ""
echo "========================================"
echo "Summary: $PASS passed, $FAIL failed"
echo "========================================"

[ "$FAIL" -eq 0 ] || exit 1
