#!/usr/bin/env bash
# generate_triage_report.sh — Aggregate all crash inputs into a triage report.
#
# Finds all crash files in corpus/*/crashes/, runs each through the target
# with sanitizer output capture, and produces reports/crash_triage/report_<timestamp>.json
#
# Usage:
#   ./scripts/generate_triage_report.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$SCRIPT_DIR/.."
BUILD_DIR="$ROOT/build/fuzzer"
REPORT_DIR="$ROOT/reports/crash_triage"
mkdir -p "$REPORT_DIR"

TIMESTAMP=$(date +%Y%m%d_%H%M%S)
REPORT_FILE="$REPORT_DIR/triage_${TIMESTAMP}.json"

echo "=== SpeechGuard Crash Triage Report ==="
echo "Scanning corpus directories for crashes..."
echo ""

# Collect all crash files
declare -a CRASH_FILES=()
declare -a CRASH_TARGETS=()

for target in fuzz_audio_validator fuzz_transcript_normalizer fuzz_json_parser fuzz_pipeline_state_machine; do
    crash_dir="$ROOT/corpus/$target/crashes"
    if [ -d "$crash_dir" ]; then
        for crash in "$crash_dir"/crash-* "$crash_dir"/slow-* "$crash_dir"/oom-* 2>/dev/null; do
            if [ -f "$crash" ]; then
                CRASH_FILES+=("$crash")
                CRASH_TARGETS+=("$target")
            fi
        done
    fi
done

TOTAL=${#CRASH_FILES[@]}
echo "Found $TOTAL crash inputs across all targets."
echo ""

if [ "$TOTAL" -eq 0 ]; then
    echo "No crashes found. Run ./scripts/run_fuzzer.sh <target> to start fuzzing."
    exit 0
fi

# Build report JSON
{
    echo "{"
    echo "  \"report_timestamp\": \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\","
    echo "  \"total_crashes\": $TOTAL,"
    echo "  \"crashes\": ["

    FIRST=true
    for i in "${!CRASH_FILES[@]}"; do
        crash_file="${CRASH_FILES[$i]}"
        target="${CRASH_TARGETS[$i]}"
        binary="$BUILD_DIR/$target"

        sha256=""
        if command -v sha256sum &>/dev/null; then
            sha256=$(sha256sum "$crash_file" | cut -d' ' -f1)
        elif command -v shasum &>/dev/null; then
            sha256=$(shasum -a 256 "$crash_file" | cut -d' ' -f1)
        fi

        file_size=$(wc -c < "$crash_file")

        # Try to get sanitizer output by running the crash
        sanitizer_output=""
        if [ -f "$binary" ]; then
            sanitizer_output=$(
                ASAN_OPTIONS="detect_leaks=0:halt_on_error=0" \
                UBSAN_OPTIONS="halt_on_error=0:print_stacktrace=0" \
                timeout 5 "$binary" "$crash_file" 2>&1 || true
            ) || true
            sanitizer_output="${sanitizer_output:0:500}" # Truncate for JSON
        fi

        if [ "$FIRST" = true ]; then
            FIRST=false
        else
            echo "    ,"
        fi

        echo "    {"
        echo "      \"target\": \"$target\","
        echo "      \"crash_file\": \"$(basename "$crash_file")\","
        echo "      \"sha256\": \"$sha256\","
        echo "      \"file_size_bytes\": $file_size,"
        echo "      \"reproduce_command\": \"ASAN_OPTIONS=detect_leaks=1 $binary $crash_file\","
        printf '      "sanitizer_output_snippet": "%s"\n' \
            "$(echo "$sanitizer_output" | head -3 | tr '\n' ' ' | sed 's/"/\\"/g')"
        echo "    }"
    done

    echo "  ]"
    echo "}"
} > "$REPORT_FILE"

echo "Triage report written to: $REPORT_FILE"
echo ""
echo "Quick summary:"
for target in fuzz_audio_validator fuzz_transcript_normalizer fuzz_json_parser fuzz_pipeline_state_machine; do
    count=$(ls "$ROOT/corpus/$target/crashes/crash-"* 2>/dev/null | wc -l || echo 0)
    printf "  %-40s %d crashes\n" "$target" "$count"
done
