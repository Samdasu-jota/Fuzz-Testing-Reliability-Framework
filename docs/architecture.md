# SpeechGuard Architecture

## Overview

SpeechGuard is a C++20 code hardening and resilience framework that stress-tests
parser-dangerous boundary surfaces in a production speech AI pipeline. The Python
pipeline (Self English Tutor) is the **target system under test**. The C++ framework
is the **hardening tooling** — it never modifies the Python code; it characterizes its
failure modes and builds a regression corpus that prevents regressions.

---

## System Layers

```
┌─────────────────────────────────────────────────────────────────┐
│              Python Production Pipeline (unchanged)             │
│                                                                 │
│  POST /api/v1/audio/upload                                      │
│       ↓                                                         │
│  AudioProcessor        audio_processing.py   pydub, noisereduce │
│       ↓                                                         │
│  WhisperTranscriber    transcription.py       OpenAI Whisper    │
│       ↓                                                         │
│  FeedbackGenerator     feedback_service.py   GPT-4o JSON        │
│       ↓                                                         │
│  PostgreSQL + MinIO + Redis                                     │
└─────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────┐
│           C++ SpeechGuard Hardening Framework (new)             │
│                                                                 │
│  AudioValidator          WAV/MP3/FLAC header parse + bounds     │
│  TranscriptNormalizer    UTF-8 validation, injection detection  │
│  APIResponseParser       Whisper + GPT-4o JSON schema enforce   │
│  PipelineStateMachine    Event transition validation            │
│  FaultInjector           10 controlled mutation types           │
│  CorpusManager           Crash lifecycle (seed→crash→regression)│
│  CrashTriager            ASan/UBSan output → structured report  │
│                                                                 │
│  libFuzzer targets (4)  ←→  ASan + UBSan  ←→  clang-tidy       │
└─────────────────────────────────────────────────────────────────┘
```

---

## Component Map

| C++ Component | Mirrors Python Code | Parser Surface |
|---------------|--------------------|----|
| `AudioValidator` | `audio_processing.py::AudioProcessor` | WAV/MP3/FLAC binary headers |
| `TranscriptNormalizer` | `transcription.py` filler removal + security | UTF-8 byte sequences, Unicode edge cases |
| `APIResponseParser` | `feedback_service.py::FeedbackGenerator` | LLM JSON (Whisper verbose_json + GPT-4o) |
| `PipelineStateMachine` | Celery task state transitions | Event byte sequences |
| `FaultInjector` | Speech AI Diagnostic fault scenarios | All boundary types |
| `CorpusManager` | — | Crash file I/O, libFuzzer corpus lifecycle |
| `CrashTriager` | Speech AI Diagnostic DTC taxonomy | ASan/UBSan output parsing |

---

## Data Flow: Bug Discovery

```
1. libFuzzer generates raw bytes
       ↓
2. Fuzz target calls C++ parser (AudioValidator::validate, etc.)
       ↓
3. ASan/UBSan instruments every memory access and integer op
       ↓
4. Bug found → libFuzzer saves crash to corpus/<target>/crashes/
       ↓
5. ./scripts/minimize_crash.sh reduces input to minimal reproducer
       ↓
6. generate_triage_report.sh re-runs crash, captures sanitizer output
       ↓
7. CrashTriager classifies: heap-buffer-overflow, schema-violation, etc.
       ↓
8. CrashTriageReport maps: crash category → DTC code → Python component
       ↓
9. Python bug is fixed (bounds check, JSON schema validation, etc.)
       ↓
10. CorpusManager::promote_to_regression() moves input to regression/
       ↓
11. CI runs regression suite: known crash inputs must not re-crash
```

---

## Foundation Type: Result<T>

Every parse function returns `Result<T>` instead of throwing exceptions.

```cpp
// Every boundary surface returns Result<T>, never throws
Result<AudioValidationResult> AudioValidator::validate(std::span<uint8_t> data);
Result<NormalizationResult>   TranscriptNormalizer::normalize(std::string_view text);
Result<WhisperTranscriptionResult> APIResponseParser::parse_whisper_response(std::string_view);
```

**Why this matters for fuzzing:**
- libFuzzer targets must not throw — a thrown exception is an unhandled crash
- `[[nodiscard]]` on `Result<T>` makes clang-tidy flag any error path that is silently ignored
- Monadic chaining (`and_then`, `map`) keeps parser pipelines readable without exception handling

---

## Sanitizer Strategy

| Build | Command | What it finds |
|-------|---------|---------------|
| `asan` | `cmake --preset asan` | Heap overflow, use-after-free, stack overflow, double-free |
| `ubsan` | `cmake --preset ubsan` | Signed integer overflow, null deref, type mismatches |
| `fuzzer` | `cmake --preset fuzzer` | Everything ASan+UBSan find, guided by coverage |
| `msan` | `cmake --preset msan` | Reads of uninitialized memory (separate — incompatible with ASan) |
| `tsan` | `cmake --preset tsan` | Data races (if threading is added) |
| `coverage` | `cmake --preset coverage` | Which code paths the fuzzer corpus exercises |
| `tidy` | `cmake --preset tidy` | Static analysis: integer division, bounds, taint flow |

**ASan + MSan incompatibility**: Both intercept heap allocation at a low level using different
mechanisms. Running them together produces false positives. They are always in separate presets
and separate CI jobs. This is enforced in `cmake/SanitizerPresets.cmake` with a `FATAL_ERROR`.

---

## WAV Parser: Key Integer Overflow Scenario

The WAV format stores chunk sizes as uint32_t in little-endian. Naive parsers compute
next-chunk offsets with:

```c
uint32_t next_offset = current_offset + 8 + chunk_size;
```

If `chunk_size = 0xFFFFFFFF` and `current_offset = 4`, the addition wraps to `3` (modular
arithmetic on uint32_t). The parser then reads from byte 3 indefinitely — an infinite loop
or OOB read.

**SpeechGuard fix** in `audio_validator.cpp`:
```cpp
// Overflow-safe chunk advancement
uint64_t next_offset = static_cast<uint64_t>(offset) + 8ULL + chunk_size;
if (next_offset > data.size()) {
    return Result<...>::Err(Error{ErrorCode::TRUNCATED_HEADER, ...});
}
// MAX_CHUNKS guard prevents infinite loops on crafted chunk chains
if (++chunks_visited > MAX_CHUNKS) {
    return Result<...>::Err(Error{ErrorCode::HEADER_FIELD_OVERFLOW, ...});
}
```

---

## UTF-8 Null Byte Injection Scenario

Python's `str` type silently accepts embedded null bytes (`\x00`). If a transcript
containing `"Hello\x00INJECT_PROMPT"` reaches GPT-4o's prompt construction code, the
null byte may split the string at the C-library level or cause the prompt to be
interpreted as two separate strings in downstream processing.

**SpeechGuard detection** in `transcript_normalizer.cpp`:
- `validate_and_fix_utf8()` replaces null bytes with U+FFFD replacement character
- `detect_prompt_injection()` checks for 15 known injection patterns before the text
  can reach any LLM call

---

## DTC Code Bridging

CrashTriageReport includes a `dtc_code` field that maps every crash category to the DTC
taxonomy defined in the Speech AI Pipeline Diagnostic project:

| Crash Category | DTC Code | Python Component |
|----------------|----------|-----------------|
| CRASH_HEAP_OVERFLOW | AUD-001 | audio_processing.py |
| CRASH_STACK_OVERFLOW | AUD-002 | audio_processing.py |
| CRASH_USE_AFTER_FREE | STT-003 | transcription.py |
| SCHEMA_VIOLATION | FBK-003 | feedback_service.py |
| MALFORMED_OUTPUT | FBK-001 | feedback_service.py |
| INVALID_STATE_TRANSITION | STT-004 | celery_tasks.py |
| STUCK_STATE | SYS-003 | celery_tasks.py |
| MEMORY_SAFETY_UBSAN | SYS-001 | (any component) |

This bridge means a single `CrashTriageReport` JSON has enough information to:
1. Reproduce the crash (`reproduce_command`)
2. Understand what the Python code should have done (`python_fix_hint`)
3. Look up the monitoring alert in the Speech AI Diagnostic dashboard (`dtc_code`)

---

## CMake Preset System

```
CMakePresets.json
├── base (hidden)     clang++/clang, C++20, FetchContent deps
├── default           Debug build, no sanitizers
├── asan              ASan + UBSan, for test suite
├── ubsan             UBSan-only (faster than asan for CI)
├── fuzzer            ASan + UBSan + libFuzzer, for fuzz targets
├── msan              MSan only (uninitialized reads)
├── tsan              TSan only (data races)
├── tidy              clang-tidy static analysis
├── coverage          LLVM source-based coverage
└── release           -O2, no sanitizers, for perf baselines
```

Each preset produces its build directory: `build/asan`, `build/fuzzer`, etc.
This allows switching between instrumentation modes without re-configuring:

```bash
cmake --preset fuzzer
cmake --build build/fuzzer --target run_fuzz_audio_validator
# (in another terminal, while fuzzing)
cmake --preset asan && cmake --build build/asan && ctest
```
