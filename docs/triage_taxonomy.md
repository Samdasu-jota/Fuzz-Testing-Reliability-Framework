# Crash Triage Taxonomy

## Overview

Every crash or anomaly discovered by SpeechGuard is classified into a `CrashCategory`
and assigned a `SeverityLevel`. The `CrashTriager` class reads sanitizer output (ASan/UBSan
stderr) and maps it to these categories, then bridges each category to:

- A **DTC code** from the Speech AI Pipeline Diagnostic project's taxonomy
- A **Python component** (which file/class has the equivalent logic)
- A **fix hint** (what the Python fix should look like)

---

## CrashCategory Enum

### Memory Safety — Detected by ASan

| Category | Value | Detection Signal | Description |
|----------|-------|-----------------|-------------|
| `CRASH_HEAP_OVERFLOW` | 0 | `heap-buffer-overflow` in ASan output | Read or write past end of heap allocation. Most common in audio header parsing when chunk_size arithmetic overflows. |
| `CRASH_USE_AFTER_FREE` | 1 | `use-after-free` in ASan output | Access to memory after it was freed. Can occur in libFuzzer targets that reuse buffer state across iterations. |
| `CRASH_STACK_OVERFLOW` | 2 | `stack-buffer-overflow` or `SIGSEGV` on stack | Write past end of stack buffer. Rare in modern C++20 with span<>, but possible in format-specific parsing loops. |
| `CRASH_ABORT` | 3 | `SIGABRT` or `assert()` fired | Explicit assertion failure. In SpeechGuard, this means an invariant in a fuzz target was violated (SM2, SM3, G1, etc.). |
| `CRASH_DOUBLE_FREE` | 4 | `attempting double-free` in ASan output | Memory freed twice. Possible in Result<T> move semantics if misused. |

### Hang / Timeout — Detected by libFuzzer

| Category | Value | Detection Signal | Description |
|----------|-------|-----------------|-------------|
| `HANG_INFINITE_LOOP` | 5 | libFuzzer `-timeout=10` exceeded | Input causes the parser to loop without making progress. Classic scenario: WAV chunk chain where each chunk points to the previous. Protected by `MAX_CHUNKS=65536` guard in `find_wav_chunk()`. |
| `HANG_DEADLOCK` | 6 | Timeout + TSan output | If threading is added: two threads waiting on each other's lock. |

### API / Integration

| Category | Value | Detection Signal | Description |
|----------|-------|-----------------|-------------|
| `TIMEOUT_API_CALL` | 7 | `FaultType::SIMULATE_API_TIMEOUT` + Python timeout | The Python pipeline doesn't handle the case where Whisper or GPT-4o API call exceeds its timeout. FaultInjector can inject this scenario. |

### Output Correctness — Detected by Fuzzer Invariants

| Category | Value | Detection Signal | Description |
|----------|-------|-----------------|-------------|
| `MALFORMED_OUTPUT` | 8 | Invariant assertion in fuzz target | The parser accepted invalid input and produced a result that violates a known constraint (e.g., `duration < 0`, `score > 10`). These are the most important: the Python pipeline would silently accept and store the bad value. |
| `SCHEMA_VIOLATION` | 9 | `Result::Err(SCHEMA_VIOLATION)` or invariant | JSON response missing a required field, or field has wrong type. |

### Memory Safety — Detected by UBSan

| Category | Value | Detection Signal | Description |
|----------|-------|-----------------|-------------|
| `MEMORY_SAFETY_UBSAN` | 10 | UBSan `signed-integer-overflow`, `null-pointer-dereference`, etc. | Undefined behavior that ASan doesn't catch. Examples: `int + int` overflow in WAV `byte_rate` arithmetic, null pointer dereference guarded by UBSan null-check instrumentation. |
| `MEMORY_SAFETY_UNINITIALIZED` | 11 | MSan `use-of-uninitialized-value` | Read of memory that was never initialized. Requires a separate MSan build — incompatible with ASan. |

### State Machine

| Category | Value | Detection Signal | Description |
|----------|-------|-----------------|-------------|
| `INVALID_STATE_TRANSITION` | 12 | `Result::Err(INVALID_TRANSITION)` | A `PipelineEvent` was applied to a `PipelineState` with no valid transition entry. In the Python pipeline, this corresponds to a Celery task being dispatched to a job in an incompatible state. |
| `STUCK_STATE` | 13 | `PipelineStateMachine::is_stuck()` | A pipeline stage exceeded its per-stage timeout. The Python pipeline may not detect this if the Celery worker crashes silently. |

### Logic

| Category | Value | Detection Signal | Description |
|----------|-------|-----------------|-------------|
| `LOGIC_ERROR` | 14 | Custom assertion or invariant | Catch-all for correctness bugs that don't fit the above: e.g., `normalize()` not being idempotent, `replay()` and step-by-step `transition()` giving different results. |

### Unknown

| Category | Value | Detection Signal | Description |
|----------|-------|-----------------|-------------|
| `UNKNOWN_CRASH` | 15 | No recognized pattern | Sanitizer output doesn't match any known pattern. Review raw sanitizer output in the `CrashTriageReport.sanitizer_output` field. |

---

## SeverityLevel

| Level | Value | Meaning | Example |
|-------|-------|---------|---------|
| `CRITICAL` | 4 | Service crash or data corruption | heap-buffer-overflow, use-after-free, stack-overflow |
| `HIGH` | 3 | Silent wrong result (propagates to DB) | score > 10 stored in PostgreSQL, duration < 0 in job record |
| `MEDIUM` | 2 | Detectable error, pipeline fails gracefully | JSON parse error → 500 returned to client |
| `LOW` | 1 | Performance degradation | Hang/timeout → slow response, no data loss |
| `INFORMATIONAL` | 0 | Interesting edge case, not a bug | Input triggers an unusual code path but produces correct result |

---

## DTC Code Mapping

The `dtc_code` field in `CrashTriageReport` maps to the DTC taxonomy in the
Speech AI Pipeline Diagnostic project:

| DTC Code | Description | Maps From |
|----------|-------------|-----------|
| `AUD-001` | Audio processing heap overflow | `CRASH_HEAP_OVERFLOW` |
| `AUD-002` | Audio processing stack overflow | `CRASH_STACK_OVERFLOW` |
| `STT-001` | Transcription service heap overflow | `CRASH_HEAP_OVERFLOW` (transcript target) |
| `STT-003` | Transcription use-after-free | `CRASH_USE_AFTER_FREE` |
| `STT-004` | Invalid pipeline state transition | `INVALID_STATE_TRANSITION` |
| `FBK-001` | Feedback score out of range | `MALFORMED_OUTPUT` (GPT-4o target) |
| `FBK-002` | Feedback duration invalid | `MALFORMED_OUTPUT` (Whisper target) |
| `FBK-003` | Feedback schema violation | `SCHEMA_VIOLATION` |
| `SYS-001` | Integer overflow (UBSan) | `MEMORY_SAFETY_UBSAN` |
| `SYS-002` | Uninitialized memory read (MSan) | `MEMORY_SAFETY_UNINITIALIZED` |
| `SYS-003` | Pipeline stuck / timeout | `STUCK_STATE`, `HANG_INFINITE_LOOP`, `TIMEOUT_API_CALL` |

---

## Reading a CrashTriageReport JSON

```json
{
  "report_id": "20240315_143022_fuzz_audio_validator_a1b2c3d4",
  "report_timestamp": "2024-03-15T14:30:22Z",
  "target_name": "fuzz_audio_validator",
  "crash_input_sha256": "a1b2c3d4e5f6...",
  "crash_input_path": "corpus/audio_validator/crashes/crash-a1b2c3d4",
  "category": "CRASH_HEAP_OVERFLOW",
  "severity": "CRITICAL",
  "reproduce_command": "ASAN_OPTIONS=detect_leaks=1 build/fuzzer/fuzz_audio_validator corpus/audio_validator/crashes/crash-a1b2c3d4",
  "sanitizer_output": "==12345==ERROR: AddressSanitizer: heap-buffer-overflow...",
  "stack_trace": "#0 hardening::AudioValidator::find_wav_chunk #1 hardening::AudioValidator::validate_wav",
  "python_component": "audio_processing.py::AudioProcessor",
  "python_fix_hint": "Add overflow-safe uint64_t arithmetic for chunk offset calculation",
  "dtc_code": "AUD-001",
  "notes": ""
}
```

**Fields**:
- `reproduce_command`: Copy-paste this to reproduce the crash on any machine with the build
- `python_component`: Which Python class has the equivalent logic that needs fixing
- `python_fix_hint`: What the fix should be (from `CrashTriager::map_to_fix_hint()`)
- `dtc_code`: Lookup in Speech AI Pipeline Diagnostic to see the monitoring alert and history

---

## Triage Workflow

```
Crash discovered
      │
      ▼
generate_triage_report.sh
  → Runs crash input through binary
  → Captures sanitizer output
  → Writes reports/crash_triage/triage_<ts>.json
      │
      ▼
Review report
  → Is it CRITICAL/HIGH? → File as P0/P1 bug
  → Is it MEDIUM?        → File as P2, schedule for next sprint
  → Is it LOW?           → Track as tech debt
      │
      ▼
Fix Python code
  → Apply fix to relevant Python component
  → Re-run crash input: must now return Result::Err (or no crash)
      │
      ▼
Minimize crash input
  → ./scripts/minimize_crash.sh <binary> <crash_file>
  → Reduces input to minimal reproducer
      │
      ▼
Promote to regression
  → CorpusManager::promote_to_regression(entry, fix_notes)
  → Moves file to corpus/<target>/regression/
  → Updates manifest.json
      │
      ▼
CI regression run
  → cmake --preset asan && ctest
  → All regression inputs must not crash
```
