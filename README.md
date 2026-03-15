# SpeechGuard

**A C++20 Fuzzing and Resilience Framework for AI-Powered Speech Processing Pipelines**

SpeechGuard stress-tests the parser-dangerous boundary surfaces of a production speech AI
pipeline (FastAPI + Whisper + GPT-4o) using libFuzzer, AddressSanitizer, UndefinedBehaviorSanitizer,
and clang-tidy static analysis. It discovers memory safety bugs and logic errors in audio
header parsing, UTF-8 transcript normalization, and LLM JSON schema validation — then
produces a minimized regression corpus that prevents those bugs from reintroducing.

---

## Architecture

```
Python Production Pipeline (unchanged)          C++ SpeechGuard Framework
─────────────────────────────────────          ──────────────────────────────────────────
AudioProcessor  (audio_processing.py)  ◄──►   AudioValidator          (WAV/MP3/FLAC)
WhisperTranscriber (transcription.py)  ◄──►   APIResponseParser       (Whisper JSON)
FeedbackGenerator (feedback_service.py)◄──►   APIResponseParser       (GPT-4o JSON)
Celery task state transitions          ◄──►   PipelineStateMachine
                                               FaultInjector  (10 mutation types)
                                               CorpusManager  (crash lifecycle)
                                               CrashTriager   (ASan output → DTC codes)
```

Every parse function returns `Result<T>` (never throws). `[[nodiscard]]` enforcement via
clang-tidy ensures no error path is silently ignored.

---

## Quick Start

### Prerequisites

- Clang 14+ with compiler-rt (for libFuzzer, ASan, UBSan)
- CMake 3.25+

```bash
# macOS
brew install llvm cmake
export PATH="$(brew --prefix llvm)/bin:$PATH"

# Ubuntu
sudo apt install clang-14 cmake ninja-build
```

### Build and run the test suite (ASan + UBSan)

```bash
cmake --preset asan
cmake --build build/asan
cd build/asan && ctest --output-on-failure
```

### Run the fuzzers

```bash
cmake --preset fuzzer
cmake --build build/fuzzer

# Fuzz audio header parsing (1 hour)
cmake --build build/fuzzer --target run_fuzz_audio_validator

# Fuzz transcript normalization (1 hour)
cmake --build build/fuzzer --target run_fuzz_transcript_normalizer

# Fuzz Whisper + GPT-4o JSON parsing (4 hours)
cmake --build build/fuzzer --target run_fuzz_json_parser

# Fuzz pipeline state machine (30 minutes)
cmake --build build/fuzzer --target run_fuzz_pipeline_state_machine
```

### Run static analysis

```bash
cmake --preset tidy
cmake --build build/tidy 2>&1 | grep "warning\|error"
```

---

## Build Presets

| Preset | Command | Purpose |
|--------|---------|---------|
| `default` | `cmake --preset default` | Debug build, no sanitizers |
| `asan` | `cmake --preset asan` | ASan + UBSan — test suite |
| `ubsan` | `cmake --preset ubsan` | UBSan only (faster CI) |
| `fuzzer` | `cmake --preset fuzzer` | ASan + UBSan + libFuzzer |
| `msan` | `cmake --preset msan` | Uninitialized memory (separate from ASan) |
| `tsan` | `cmake --preset tsan` | Thread safety |
| `tidy` | `cmake --preset tidy` | clang-tidy static analysis |
| `coverage` | `cmake --preset coverage` | LLVM source-based coverage |
| `release` | `cmake --preset release` | `-O2`, no sanitizers |

---

## Bug Classes Found

### AUD-001: Integer Overflow in WAV Chunk Size Arithmetic

**Input**: A WAV file where `chunk_size = 0xFFFFFFFF`

**Root cause**: `uint32_t next_offset = current_offset + 8 + chunk_size` wraps to `3`.
The parser reads from byte 3 indefinitely.

**Fix**: Use `uint64_t` for offset arithmetic with an explicit bounds check before advancing.

**Reproduce**:
```bash
ASAN_OPTIONS=detect_leaks=1 build/fuzzer/fuzz_audio_validator \
    corpus/audio_validator/crashes/crash-<sha256>
```

---

### STT-001: Null Byte Injection Through Transcript

**Input**: A transcript string containing `\x00` followed by prompt injection text

**Root cause**: Python's `str` type accepts embedded null bytes. The null byte splits the
string at the C-library level when passed to GPT-4o's prompt construction.

**Fix**: `TranscriptNormalizer::remove_null_bytes()` replaces `\x00` with U+FFFD before
any LLM call. Python equivalent: `text.replace('\x00', '')` in `transcription.py`.

---

### FBK-003: Truncated Whisper JSON Accepted as Valid

**Input**: A Whisper `verbose_json` response truncated at byte 150 (mid-segments array)

**Root cause**: Python's `json.loads()` raises `JSONDecodeError`, but the try/except block
in `feedback_service.py` swallows the error and returns an empty feedback object.

**Fix**: Distinguish `JSONDecodeError` (malformed input) from field-access errors (schema
violation). The C++ `APIResponseParser` returns `ErrorCode::MALFORMED_JSON` vs
`ErrorCode::SCHEMA_VIOLATION` distinctly.

---

## Project Structure

```
├── CMakeLists.txt              Root CMake (C++20, FetchContent)
├── CMakePresets.json           9 build presets
├── .clang-tidy                 Static analysis checks
├── .clang-format               Code style
│
├── cmake/
│   ├── CompilerWarnings.cmake  -Wall -Wextra -Wpedantic + security flags
│   ├── SanitizerPresets.cmake  apply_sanitizer_flags() function
│   ├── ClangTidyIntegration.cmake
│   └── FuzzTargets.cmake       add_fuzz_target() helper
│
├── include/hardening/          Public API headers
│   ├── result.hpp              Result<T,E> monadic error type
│   ├── audio_validator.hpp     WAV/MP3/FLAC header parsing
│   ├── transcript_normalizer.hpp  UTF-8 + injection detection
│   ├── api_response_parser.hpp    Whisper + GPT-4o JSON
│   ├── pipeline_state_machine.hpp State transition validation
│   ├── fault_injector.hpp      10-type controlled mutation
│   ├── corpus_manager.hpp      Crash lifecycle management
│   └── crash_triage.hpp        ASan output → structured report
│
├── src/                        Implementations
├── fuzz/                       libFuzzer targets (4)
├── tests/                      GoogleTest suite
├── corpus/                     Seed inputs + crash inputs
├── scripts/                    Automation (build, fuzz, triage)
├── reports/                    Generated triage JSON + coverage HTML
└── docs/                       Architecture, fuzzing guide, taxonomy
```

---

## Corpus Management

After a fuzzing run finds crashes:

```bash
# 1. View what was found
./scripts/generate_triage_report.sh

# 2. Minimize a crash to its smallest reproducer
./scripts/minimize_crash.sh build/fuzzer/fuzz_audio_validator \
    corpus/audio_validator/crashes/crash-abc123

# 3. Deduplicate the corpus (remove inputs that don't add coverage)
./scripts/merge_corpus.sh fuzz_audio_validator

# 4. After fixing the Python bug, promote crash to regression suite
#    (CorpusManager::promote_to_regression() in C++ API, or manually)
mv corpus/audio_validator/crashes/crash-abc123_minimized \
   corpus/audio_validator/regression/
```

---

## Coverage

After building with the `coverage` preset:

```bash
cmake --preset coverage && cmake --build build/coverage
cd build/coverage && LLVM_PROFILE_FILE="default.profraw" ctest
llvm-profdata merge -sparse *.profraw -o default.profdata
llvm-cov show ./fuzz_audio_validator \
    -instr-profile=default.profdata \
    -format=html -output-dir=../../reports/coverage/audio_validator/
```

Open `reports/coverage/audio_validator/index.html` for line-by-line coverage.

---

## Scripts

| Script | Purpose |
|--------|---------|
| `scripts/run_fuzzer.sh <target>` | Build fuzzer preset + run target |
| `scripts/minimize_crash.sh <binary> <crash>` | Run `-minimize_crash=1` |
| `scripts/merge_corpus.sh <target>` | Run `-merge=1` for deduplication |
| `scripts/run_all_sanitizers.sh` | ASan + UBSan + MSan test suite |
| `scripts/generate_triage_report.sh` | Aggregate crashes → JSON report |

---

## Documentation

- [Architecture](docs/architecture.md) — System design, data flow, design decisions
- [Fuzzing Guide](docs/fuzzing_guide.md) — How to run fuzzers, interpret output, fix crashes
- [Triage Taxonomy](docs/triage_taxonomy.md) — CrashCategory enum, severity levels, DTC mapping

---

## Dependencies (via CMake FetchContent)

| Library | Version | Purpose |
|---------|---------|---------|
| nlohmann/json | v3.11.3 | JSON parsing for Whisper/GPT-4o responses |
| GoogleTest | v1.14.0 | Unit test framework |
| utfcpp | v4.0.4 | UTF-8 validation reference implementation |

---

## Design Decisions

**libFuzzer over AFL++**: In-process execution (no fork overhead) gives 10x throughput for
sub-millisecond parsers. Unified LLVM toolchain with ASan/UBSan via SanitizerCoverage.
FuzzedDataProvider enables structured fuzzing. AFL++ is better for black-box binaries or
fork-heavy targets.

**Hybrid C++/Python architecture**: C++ reimplements parser-dangerous boundary surfaces
(audio headers, UTF-8 sequences, LLM JSON schema). Python business logic is unchanged.
The C++ implementation is the *specification* of what the Python should do — discrepancies
are bugs. This avoids a 1000x slowdown from subprocess-based Python fuzzing.

**Result\<T\> over exceptions**: Fuzz targets must not throw — an uncaught exception is a
crash. `[[nodiscard]]` enforced by clang-tidy ensures every error path is handled. Monadic
chaining (`and_then`, `map`) keeps parse pipelines readable.

**ASan and MSan in separate presets**: They use different heap interception mechanisms.
Running together produces false positives. Enforced by `FATAL_ERROR` in
`cmake/SanitizerPresets.cmake`.

**Corpus minimization always**: A 10KB crash input has noise. A 44-byte minimized input
isolates exactly which WAV field triggers the bug. That's the regression test.
