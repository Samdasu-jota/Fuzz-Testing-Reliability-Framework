#!/usr/bin/env bash
# minimize_crash.sh — Reduce a crash input to its minimal reproducing form.
#
# Usage:
#   ./scripts/minimize_crash.sh fuzz_audio_validator corpus/audio_validator/crashes/crash-abc123
#
# libFuzzer's -minimize_crash=1 removes bytes from the input while preserving
# the crash. This turns a 10KB input into a 44-byte input that triggers the
# exact same bug — much easier to analyze and add to regression tests.

set -euo pipefail

TARGET="${1:?Usage: $0 <target_name> <crash_file>}"
CRASH_FILE="${2:?Usage: $0 <target_name> <crash_file>}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$SCRIPT_DIR/.."
BUILD_DIR="$ROOT/build/fuzzer"
BINARY="$BUILD_DIR/$TARGET"

if [ ! -f "$BINARY" ]; then
    echo "Error: $BINARY not found. Run ./scripts/run_fuzzer.sh $TARGET first."
    exit 1
fi

if [ ! -f "$CRASH_FILE" ]; then
    echo "Error: crash file $CRASH_FILE not found."
    exit 1
fi

CRASH_DIR="$(dirname "$CRASH_FILE")"
CRASH_BASE="$(basename "$CRASH_FILE")"
MINIMIZED_FILE="$CRASH_DIR/${CRASH_BASE}_minimized"

echo "=== Crash Minimization ==="
echo "Target:  $TARGET"
echo "Input:   $CRASH_FILE ($(wc -c < "$CRASH_FILE") bytes)"
echo "Output:  $MINIMIZED_FILE"
echo ""

ASAN_OPTIONS="detect_leaks=1:halt_on_error=1:abort_on_error=1" \
UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1" \
"$BINARY" \
    -minimize_crash=1 \
    -runs=1000000 \
    -artifact_prefix="$CRASH_DIR/" \
    "$CRASH_FILE"

# libFuzzer writes the minimized version as minimized-from-<sha>
MINIMIZED=$(ls "$CRASH_DIR"/minimized-* 2>/dev/null | head -1 || echo "")
if [ -n "$MINIMIZED" ]; then
    mv "$MINIMIZED" "$MINIMIZED_FILE"
    echo ""
    echo "=== Minimization complete ==="
    echo "Original:  $(wc -c < "$CRASH_FILE") bytes"
    echo "Minimized: $(wc -c < "$MINIMIZED_FILE") bytes"
    echo ""
    echo "Reproduce: ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 $BINARY $MINIMIZED_FILE"
fi
