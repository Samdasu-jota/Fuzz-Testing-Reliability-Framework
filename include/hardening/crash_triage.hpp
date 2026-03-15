#pragma once

// crash_triage.hpp — Classifies and structures failures found by the framework.
//
// When libFuzzer finds a crash, it saves the input to corpus/<target>/crashes/.
// The CrashTriager parses the sanitizer output (ASan/UBSan stderr), classifies
// the crash category, assigns severity, and produces a CrashTriageReport JSON.
//
// The DTC code field bridges this project with the Speech AI Pipeline Diagnostic
// project — each crash maps to one of its DTC codes (AUD-001, STT-001, etc.),
// so failures from both systems can be tracked in the same taxonomy.

#include "result.hpp"
#include <chrono>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace hardening {

// ---------------------------------------------------------------------------
// Crash classification taxonomy
// ---------------------------------------------------------------------------
enum class CrashCategory : uint8_t {
    // Memory safety (caught by ASan)
    CRASH_SEGFAULT,            // SIGSEGV — null dereference, OOB write
    CRASH_HEAP_OVERFLOW,       // heap-buffer-overflow
    CRASH_STACK_OVERFLOW,      // stack-buffer-overflow
    CRASH_USE_AFTER_FREE,      // use-after-free
    CRASH_DOUBLE_FREE,         // double-free
    CRASH_ABORT,               // SIGABRT — failed assert, std::terminate

    // Memory safety (caught by UBSan)
    MEMORY_SAFETY_UBSAN,       // signed-integer-overflow, pointer alignment, etc.
    MEMORY_SAFETY_UNINITIALIZED, // MSan: use of uninitialized memory

    // Liveness
    HANG_INFINITE_LOOP,        // libFuzzer -timeout= exceeded
    HANG_DEADLOCK,             // TSan detected deadlock

    // Logic / correctness (caught by assert invariants in fuzz targets)
    MALFORMED_OUTPUT,          // Parser accepted invalid input as valid
    SCHEMA_VIOLATION,          // Schema constraint violated in Ok result
    INVALID_STATE_TRANSITION,  // PipelineStateMachine returned invalid state
    STUCK_STATE,               // State machine stuck in processing state

    // API / network (caught by FaultInjector tests)
    TIMEOUT_API_UNHANDLED,     // API timeout not caught in Python pipeline
    PARTIAL_RESPONSE_ACCEPTED, // Truncated JSON accepted as complete

    LOGIC_ERROR,               // Wrong output, no memory safety issue
    UNKNOWN,
};

enum class SeverityLevel : uint8_t {
    CRITICAL,       // Memory safety bug, exploitable crash, data corruption
    HIGH,           // Hang, malformed output reaching LLM, schema violation
    MEDIUM,         // Invalid state, stuck state, logic error with safe fallback
    LOW,            // Cosmetic issue, redundant check
    INFORMATIONAL,
};

// ---------------------------------------------------------------------------
// CrashTriageReport — structured record of one finding
// ---------------------------------------------------------------------------
struct CrashTriageReport {
    // Identity
    std::string report_id;           // UUID-like identifier
    std::string target_name;         // e.g., "fuzz_audio_validator"
    std::string crash_input_sha256;  // For deduplication and corpus tracking

    // Classification
    CrashCategory  category{CrashCategory::UNKNOWN};
    SeverityLevel  severity{SeverityLevel::INFORMATIONAL};
    std::string    title;            // One-line summary
    std::string    description;      // Detailed explanation

    // Reproduction
    std::filesystem::path crash_input_path;
    std::string           reproduce_command; // Exact command to reproduce
    std::optional<std::filesystem::path> minimized_input_path;

    // Technical details
    std::string              sanitizer_output;  // Raw ASan/UBSan stderr
    std::optional<std::string> erroring_field;  // For schema violations
    std::optional<uint64_t>  fault_address;     // For memory bugs

    // Timeline
    std::chrono::system_clock::time_point discovered_at;
    std::string status{"open"};  // "open" | "fixed" | "wont_fix" | "regression_added"

    // Bridge to Python pipeline and Speech AI Diagnostic DTC system
    std::string python_component;  // e.g., "audio_processing.py::convert_audio"
    std::string python_fix_hint;   // What to fix in the Python code
    std::string dtc_code;          // e.g., "AUD-001" (from diagnostic project)

    // JSON serialization
    [[nodiscard]] std::string to_json() const;
    [[nodiscard]] static std::string category_name(CrashCategory c) noexcept;
    [[nodiscard]] static std::string severity_name(SeverityLevel s) noexcept;
};

// ---------------------------------------------------------------------------
// CrashTriager — classifies a crash from sanitizer output
// ---------------------------------------------------------------------------
class CrashTriager {
public:
    // Primary triage — parse sanitizer stderr and classify
    [[nodiscard]] CrashTriageReport
    triage(std::string_view sanitizer_stderr,
           std::string_view target_name,
           std::string_view crash_input_path,
           std::string_view crash_input_sha256) const;

    // Quick classification from signal number alone
    [[nodiscard]] CrashCategory classify_by_signal(int signal_number) const noexcept;

    // Parse ASan error type from stderr
    [[nodiscard]] CrashCategory classify_asan_output(std::string_view asan_text) const;

    // Parse UBSan error type from stderr
    [[nodiscard]] CrashCategory classify_ubsan_output(std::string_view ubsan_text) const;

    // Map crash category to DTC code (bridges to Speech AI Diagnostic project)
    [[nodiscard]] static std::string
    map_to_dtc_code(CrashCategory category, std::string_view target_name) noexcept;

    // Assign default severity for a crash category
    [[nodiscard]] static SeverityLevel
    default_severity(CrashCategory category) noexcept;

    // Generate reproduce command for a crash input
    [[nodiscard]] static std::string
    build_reproduce_command(std::string_view target_binary,
                             std::string_view crash_input_path) noexcept;

    // Map target name to Python component
    [[nodiscard]] static std::string
    map_to_python_component(std::string_view target_name) noexcept;

    [[nodiscard]] static std::string
    map_to_python_fix_hint(CrashCategory category,
                            std::string_view target_name) noexcept;

private:
    [[nodiscard]] static std::string generate_report_id() noexcept;
};

} // namespace hardening
