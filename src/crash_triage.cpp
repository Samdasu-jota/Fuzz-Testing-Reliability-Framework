#include "hardening/crash_triage.hpp"
#include <csignal>
#include <ctime>
#include <iomanip>
#include <random>
#include <sstream>

namespace hardening {

// ---------------------------------------------------------------------------
// CrashTriageReport::to_json()
// ---------------------------------------------------------------------------
std::string CrashTriageReport::to_json() const {
    // Hand-rolled JSON serialization — intentionally avoids nlohmann/json
    // so the triage system works even if the JSON parser itself crashes.
    auto escape = [](const std::string& s) {
        std::string out;
        out.reserve(s.size() + 2);
        out.push_back('"');
        for (char c : s) {
            if (c == '"')       out += "\\\"";
            else if (c == '\\') out += "\\\\";
            else if (c == '\n') out += "\\n";
            else if (c == '\r') out += "\\r";
            else if (c == '\t') out += "\\t";
            else out.push_back(c);
        }
        out.push_back('"');
        return out;
    };

    auto time_str = [](std::chrono::system_clock::time_point tp) {
        auto t = std::chrono::system_clock::to_time_t(tp);
        std::ostringstream oss;
        oss << std::put_time(std::gmtime(&t), "%Y-%m-%dT%H:%M:%SZ");
        return oss.str();
    };

    std::ostringstream j;
    j << "{\n";
    j << "  \"report_id\": "          << escape(report_id)            << ",\n";
    j << "  \"target_name\": "        << escape(target_name)          << ",\n";
    j << "  \"crash_input_sha256\": " << escape(crash_input_sha256)   << ",\n";
    j << "  \"category\": "           << escape(category_name(category)) << ",\n";
    j << "  \"severity\": "           << escape(severity_name(severity))  << ",\n";
    j << "  \"title\": "              << escape(title)                 << ",\n";
    j << "  \"description\": "        << escape(description)           << ",\n";
    j << "  \"reproduce_command\": "  << escape(reproduce_command)     << ",\n";
    j << "  \"python_component\": "   << escape(python_component)      << ",\n";
    j << "  \"python_fix_hint\": "    << escape(python_fix_hint)       << ",\n";
    j << "  \"dtc_code\": "           << escape(dtc_code)              << ",\n";
    j << "  \"status\": "             << escape(status)                << ",\n";
    j << "  \"discovered_at\": "      << escape(time_str(discovered_at)) << "\n";
    j << "}";
    return j.str();
}

std::string CrashTriageReport::category_name(CrashCategory c) noexcept {
    switch (c) {
        case CrashCategory::CRASH_SEGFAULT:               return "CRASH_SEGFAULT";
        case CrashCategory::CRASH_HEAP_OVERFLOW:          return "CRASH_HEAP_OVERFLOW";
        case CrashCategory::CRASH_STACK_OVERFLOW:         return "CRASH_STACK_OVERFLOW";
        case CrashCategory::CRASH_USE_AFTER_FREE:         return "CRASH_USE_AFTER_FREE";
        case CrashCategory::CRASH_DOUBLE_FREE:            return "CRASH_DOUBLE_FREE";
        case CrashCategory::CRASH_ABORT:                  return "CRASH_ABORT";
        case CrashCategory::MEMORY_SAFETY_UBSAN:          return "MEMORY_SAFETY_UBSAN";
        case CrashCategory::MEMORY_SAFETY_UNINITIALIZED:  return "MEMORY_SAFETY_UNINITIALIZED";
        case CrashCategory::HANG_INFINITE_LOOP:           return "HANG_INFINITE_LOOP";
        case CrashCategory::HANG_DEADLOCK:                return "HANG_DEADLOCK";
        case CrashCategory::MALFORMED_OUTPUT:             return "MALFORMED_OUTPUT";
        case CrashCategory::SCHEMA_VIOLATION:             return "SCHEMA_VIOLATION";
        case CrashCategory::INVALID_STATE_TRANSITION:     return "INVALID_STATE_TRANSITION";
        case CrashCategory::STUCK_STATE:                  return "STUCK_STATE";
        case CrashCategory::TIMEOUT_API_UNHANDLED:        return "TIMEOUT_API_UNHANDLED";
        case CrashCategory::PARTIAL_RESPONSE_ACCEPTED:    return "PARTIAL_RESPONSE_ACCEPTED";
        case CrashCategory::LOGIC_ERROR:                  return "LOGIC_ERROR";
        default:                                          return "UNKNOWN";
    }
}

std::string CrashTriageReport::severity_name(SeverityLevel s) noexcept {
    switch (s) {
        case SeverityLevel::CRITICAL:      return "CRITICAL";
        case SeverityLevel::HIGH:          return "HIGH";
        case SeverityLevel::MEDIUM:        return "MEDIUM";
        case SeverityLevel::LOW:           return "LOW";
        case SeverityLevel::INFORMATIONAL: return "INFORMATIONAL";
        default:                           return "UNKNOWN";
    }
}

// ---------------------------------------------------------------------------
// CrashTriager
// ---------------------------------------------------------------------------
std::string CrashTriager::generate_report_id() noexcept {
    // Simple random hex ID — sufficient for local corpus management
    std::mt19937 rng{std::random_device{}()};
    std::uniform_int_distribution<uint32_t> dist;
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (int i = 0; i < 4; i++) {
        oss << std::setw(8) << dist(rng);
        if (i < 3) oss << "-";
    }
    return oss.str();
}

CrashCategory CrashTriager::classify_by_signal(int signal_number) const noexcept {
    switch (signal_number) {
        case SIGSEGV: return CrashCategory::CRASH_SEGFAULT;
        case SIGABRT: return CrashCategory::CRASH_ABORT;
        case SIGFPE:  return CrashCategory::MEMORY_SAFETY_UBSAN; // FPE from UBSan
        default:      return CrashCategory::UNKNOWN;
    }
}

CrashCategory CrashTriager::classify_asan_output(std::string_view text) const {
    // ASan error type strings in the first line of its report
    if (text.find("heap-buffer-overflow")  != std::string_view::npos) return CrashCategory::CRASH_HEAP_OVERFLOW;
    if (text.find("stack-buffer-overflow") != std::string_view::npos) return CrashCategory::CRASH_STACK_OVERFLOW;
    if (text.find("use-after-free")        != std::string_view::npos) return CrashCategory::CRASH_USE_AFTER_FREE;
    if (text.find("double-free")           != std::string_view::npos) return CrashCategory::CRASH_DOUBLE_FREE;
    if (text.find("SEGV")                  != std::string_view::npos) return CrashCategory::CRASH_SEGFAULT;
    if (text.find("AddressSanitizer")      != std::string_view::npos) return CrashCategory::CRASH_ABORT;
    return CrashCategory::UNKNOWN;
}

CrashCategory CrashTriager::classify_ubsan_output(std::string_view text) const {
    if (text.find("signed integer overflow")  != std::string_view::npos) return CrashCategory::MEMORY_SAFETY_UBSAN;
    if (text.find("unsigned integer overflow") != std::string_view::npos) return CrashCategory::MEMORY_SAFETY_UBSAN;
    if (text.find("null pointer dereference")  != std::string_view::npos) return CrashCategory::CRASH_SEGFAULT;
    if (text.find("runtime error")             != std::string_view::npos) return CrashCategory::MEMORY_SAFETY_UBSAN;
    return CrashCategory::UNKNOWN;
}

SeverityLevel CrashTriager::default_severity(CrashCategory category) noexcept {
    switch (category) {
        case CrashCategory::CRASH_HEAP_OVERFLOW:
        case CrashCategory::CRASH_STACK_OVERFLOW:
        case CrashCategory::CRASH_USE_AFTER_FREE:
        case CrashCategory::CRASH_DOUBLE_FREE:
        case CrashCategory::CRASH_SEGFAULT:
        case CrashCategory::MEMORY_SAFETY_UNINITIALIZED:
            return SeverityLevel::CRITICAL;

        case CrashCategory::CRASH_ABORT:
        case CrashCategory::HANG_INFINITE_LOOP:
        case CrashCategory::HANG_DEADLOCK:
        case CrashCategory::MALFORMED_OUTPUT:
        case CrashCategory::SCHEMA_VIOLATION:
        case CrashCategory::PARTIAL_RESPONSE_ACCEPTED:
            return SeverityLevel::HIGH;

        case CrashCategory::MEMORY_SAFETY_UBSAN:
        case CrashCategory::INVALID_STATE_TRANSITION:
        case CrashCategory::STUCK_STATE:
        case CrashCategory::TIMEOUT_API_UNHANDLED:
            return SeverityLevel::MEDIUM;

        case CrashCategory::LOGIC_ERROR:
            return SeverityLevel::LOW;

        default:
            return SeverityLevel::INFORMATIONAL;
    }
}

std::string CrashTriager::map_to_dtc_code(CrashCategory category,
                                            std::string_view target_name) noexcept {
    // Map crash category + target to the DTC codes used by Speech AI Pipeline Diagnostic
    if (target_name.find("audio") != std::string_view::npos) {
        if (category == CrashCategory::CRASH_HEAP_OVERFLOW ||
            category == CrashCategory::MEMORY_SAFETY_UBSAN)  return "AUD-001";
        return "AUD-002";
    }
    if (target_name.find("transcript") != std::string_view::npos) {
        if (category == CrashCategory::SCHEMA_VIOLATION ||
            category == CrashCategory::MALFORMED_OUTPUT)     return "STT-003";
        return "STT-001";
    }
    if (target_name.find("json") != std::string_view::npos) {
        if (category == CrashCategory::SCHEMA_VIOLATION)  return "FBK-003";
        if (category == CrashCategory::MALFORMED_OUTPUT)     return "FBK-001";
        return "STT-001";
    }
    if (target_name.find("state") != std::string_view::npos) {
        return "STT-004";
    }
    if (category == CrashCategory::HANG_INFINITE_LOOP ||
        category == CrashCategory::TIMEOUT_API_UNHANDLED)    return "SYS-003";
    if (category == CrashCategory::CRASH_HEAP_OVERFLOW ||
        category == CrashCategory::CRASH_USE_AFTER_FREE)     return "SYS-001";
    return "UNKNOWN";
}

std::string CrashTriager::map_to_python_component(std::string_view target_name) noexcept {
    if (target_name.find("audio") != std::string_view::npos)
        return "services/audio_processing.py::AudioProcessingService";
    if (target_name.find("transcript") != std::string_view::npos)
        return "services/transcription.py::TranscriptionService::_clean_transcript";
    if (target_name.find("json") != std::string_view::npos)
        return "services/feedback_service.py::FeedbackService::_parse_response";
    if (target_name.find("state") != std::string_view::npos)
        return "services/job_manager.py::JobManager";
    return "unknown";
}

std::string CrashTriager::map_to_python_fix_hint(CrashCategory category,
                                                   std::string_view target_name) noexcept {
    if (target_name.find("audio") != std::string_view::npos) {
        if (category == CrashCategory::MEMORY_SAFETY_UBSAN)
            return "Add explicit bounds check before chunk_size arithmetic. "
                   "Use: if chunk_size > len(data) - offset: raise AudioProcessingError(...)";
        return "Add format validation before passing to pydub. Check magic bytes first.";
    }
    if (target_name.find("transcript") != std::string_view::npos) {
        if (category == CrashCategory::SCHEMA_VIOLATION)
            return "Add: text = text.encode('utf-8', errors='replace').decode('utf-8') "
                   "before passing to GPT-4o prompt. Also strip null bytes: text.replace('\\x00', '')";
        return "Add sanitization step between Whisper output and GPT-4o prompt construction.";
    }
    if (target_name.find("json") != std::string_view::npos) {
        return "Add schema validation after json.loads(). Check: "
               "0 <= scores['grammar'] <= 10, len(segments) <= 10000, "
               "avg_logprob <= 0.0, duration >= 0.0";
    }
    if (category == CrashCategory::STUCK_STATE)
        return "Add timeout monitoring in tasks.py. Each stage should have an explicit "
               "asyncio.wait_for() with the stage-specific timeout budget.";
    return "Review error handling for this code path.";
}

std::string CrashTriager::build_reproduce_command(std::string_view target_binary,
                                                    std::string_view crash_input_path) noexcept {
    return std::string("ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 "
                       "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 ") +
           std::string(target_binary) + " " + std::string(crash_input_path);
}

CrashTriageReport
CrashTriager::triage(std::string_view sanitizer_stderr,
                      std::string_view target_name,
                      std::string_view crash_input_path,
                      std::string_view crash_input_sha256) const {
    CrashTriageReport report;
    report.report_id          = generate_report_id();
    report.target_name        = std::string(target_name);
    report.crash_input_sha256 = std::string(crash_input_sha256);
    report.crash_input_path   = std::filesystem::path(crash_input_path);
    report.discovered_at      = std::chrono::system_clock::now();
    report.sanitizer_output   = std::string(sanitizer_stderr);

    // Classify
    std::string stderr_str(sanitizer_stderr);
    if (stderr_str.find("AddressSanitizer") != std::string::npos) {
        report.category = classify_asan_output(sanitizer_stderr);
    } else if (stderr_str.find("UndefinedBehaviorSanitizer") != std::string::npos ||
               stderr_str.find("runtime error") != std::string::npos) {
        report.category = classify_ubsan_output(sanitizer_stderr);
    } else if (stderr_str.find("timeout") != std::string::npos ||
               stderr_str.find("TIMEOUT") != std::string::npos) {
        report.category = CrashCategory::HANG_INFINITE_LOOP;
    } else if (stderr_str.find("Assertion") != std::string::npos ||
               stderr_str.find("assert") != std::string::npos) {
        report.category = CrashCategory::MALFORMED_OUTPUT; // Invariant violation in fuzzer
    } else {
        report.category = CrashCategory::UNKNOWN;
    }

    report.severity          = default_severity(report.category);
    report.dtc_code          = map_to_dtc_code(report.category, target_name);
    report.python_component  = map_to_python_component(target_name);
    report.python_fix_hint   = map_to_python_fix_hint(report.category, target_name);
    report.reproduce_command = build_reproduce_command(
        std::string("./build/fuzzer/") + std::string(target_name),
        crash_input_path);

    // Generate title from category + target
    report.title = std::string(CrashTriageReport::category_name(report.category)) +
                   " in " + std::string(target_name);

    return report;
}

} // namespace hardening
