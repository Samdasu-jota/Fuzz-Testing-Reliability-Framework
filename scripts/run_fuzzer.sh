#!/usr/bin/env bash
# run_fuzzer.sh — Build the fuzzer preset and run a specific fuzz target.
#
# Usage:
#   ./scripts/run_fuzzer.sh fuzz_audio_validator [duration_seconds]
#   ./scripts/run_fuzzer.sh fuzz_json_parser 7200
#
# The fuzzer preset uses: clang++ -fsanitize=fuzzer,address,undefined
# All crash inputs are saved to corpus/<target>/crashes/

set -euo pipefail

TARGET="${1:-fuzz_audio_validator}"
DURATION="${2:-3600}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$SCRIPT_DIR/.."
BUILD_DIR="$ROOT/build/fuzzer"

echo "=== SpeechGuard Fuzzer ==="
echo "Target:   $TARGET"
echo "Duration: ${DURATION}s"
echo ""

# Step 1: Configure and build
echo "[1/3] Configuring fuzzer build..."
cmake --preset fuzzer -S "$ROOT" -B "$BUILD_DIR" 2>&1 | tail -5

echo "[2/3] Building $TARGET..."
cmake --build "$BUILD_DIR" --target "$TARGET" --parallel "$(nproc 2>/dev/null || sysctl -n hw.ncpu)"

# Step 2: Create crash directory
CRASH_DIR="$ROOT/corpus/$TARGET/crashes"
SEED_DIR="$ROOT/corpus/$TARGET/seeds"
mkdir -p "$CRASH_DIR" "$SEED_DIR"

# Step 3: Run the fuzzer
echo "[3/3] Running fuzzer (${DURATION}s, artifacts -> $CRASH_DIR)..."
echo ""

BINARY="$BUILD_DIR/$TARGET"

ASAN_OPTIONS="detect_leaks=1:halt_on_error=1:abort_on_error=1" \
UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1" \
"$BINARY" \
    "$SEED_DIR" \
    -max_total_time="$DURATION" \
    -timeout=10 \
    -artifact_prefix="$CRASH_DIR/" \
    -print_final_stats=1 \
    -detect_leaks=1 \
    -rss_limit_mb=2048

echo ""
echo "=== Fuzzing complete ==="
echo "Crash inputs saved to: $CRASH_DIR"

CRASH_COUNT=$(ls "$CRASH_DIR"/crash-* 2>/dev/null | wc -l || echo 0)
echo "Crashes found: $CRASH_COUNT"

if [ "$CRASH_COUNT" -gt 0 ]; then
    echo ""
    echo "To reproduce a crash:"
    echo "  ./scripts/reproduce_crash.sh $TARGET <crash_file>"
    echo ""
    echo "To minimize a crash:"
    echo "  ./scripts/minimize_crash.sh $TARGET <crash_file>"
fi
