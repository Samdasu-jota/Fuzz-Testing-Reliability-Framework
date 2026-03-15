// include/hardening/fault_injector.hpp — Controlled fault injection for resilience testing.
//
// FaultInjector mutates valid inputs (audio bytes, JSON strings) in controlled,
// reproducible ways to test that the Python pipeline handles degraded inputs gracefully.
//
// Design goals:
//   - Deterministic: given (fault_type, seed), always produces the same mutation.
//   - Non-destructive: operates on copies; original data is not modified.
//   - Composable: multiple faults can be applied in sequence (replay_fault supports this).
//   - Bridges to Python: FaultInjectionResult includes python_component so callers
//     know which Python class they are stress-testing.
//
// The 10 fault types map directly to the 8 fault scenarios in Speech AI Pipeline Diagnostic
// plus 2 additional faults targeting the C++ boundary surfaces.

#pragma once

#include "hardening/result.hpp"
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace hardening {

// ---------------------------------------------------------------------------
// FaultType — The 10 controlled mutation categories
// ---------------------------------------------------------------------------

enum class FaultType : uint8_t {
    // Audio faults (target: AudioValidator / audio_processing.py)
    CORRUPT_WAV_MAGIC       = 0,  // Overwrite first 4 bytes (RIFF magic) with garbage
    TRUNCATE_WAV_HEADER     = 1,  // Truncate input before fmt chunk is complete
    OVERFLOW_CHANNEL_COUNT  = 2,  // Set num_channels to 0xFFFF (65535)
    INJECT_ZERO_SAMPLE_RATE = 3,  // Set sample_rate field to 0

    // Whisper JSON faults (target: APIResponseParser / transcription.py)
    TRUNCATE_WHISPER_JSON   = 4,  // Truncate JSON string mid-field (after N bytes)
    INJECT_NEGATIVE_DURATION = 5, // Set "duration" field to -1.0

    // GPT-4o JSON faults (target: APIResponseParser / feedback_service.py)
    REMOVE_REQUIRED_FIELD   = 6,  // Remove a randomly-selected required key
    INJECT_SCORE_OUT_OF_RANGE = 7, // Set a score field to 99.9 (> MAX_SCORE=10)

    // Generic faults (target: any text/binary boundary)
    INJECT_OVERSIZED_STRING = 8,  // Append 1MB of 'A' to the input string
    INJECT_INVALID_TRANSITION = 9 // For state machine: insert an invalid event byte
};

// ---------------------------------------------------------------------------
// FaultInjectionSpec — Parameters controlling a single fault application
// ---------------------------------------------------------------------------

struct FaultInjectionSpec {
    FaultType fault_type;

    // Seed for deterministic byte selection / position choices.
    uint64_t seed{42};

    // For TRUNCATE_* faults: truncate after this many bytes (0 = auto at ~50%).
    size_t truncate_at_byte{0};

    // For REMOVE_REQUIRED_FIELD: which field index to remove (0 = first, wraps).
    uint8_t field_index{0};

    // For INJECT_OVERSIZED_STRING: how many bytes to append (default 1MB).
    size_t oversized_bytes{1024 * 1024};
};

// ---------------------------------------------------------------------------
// FaultInjectionResult — Outcome of applying a fault
// ---------------------------------------------------------------------------

struct FaultInjectionResult {
    bool success{false};
    FaultType fault_type;
    std::string description;           // Human-readable summary of what was mutated
    size_t mutation_offset{0};         // Byte offset where the mutation was applied
    size_t mutation_length{0};         // Number of bytes mutated / inserted / removed
    std::string python_component;      // e.g. "audio_processing.py::AudioProcessor"
    std::string reproduce_hint;        // How to reproduce: field name, seed value, etc.
};

// ---------------------------------------------------------------------------
// FaultInjector — Main class
// ---------------------------------------------------------------------------

class FaultInjector {
public:
    // seed: base seed for all deterministic operations. Individual FaultInjectionSpec
    // seeds XOR with this to allow batch runs with different per-fault randomness.
    explicit FaultInjector(uint64_t base_seed = 0) noexcept;

    // -----------------------------------------------------------------------
    // Audio fault injection (operates on raw bytes)
    // -----------------------------------------------------------------------

    // Mutates `data` in-place according to spec. Returns a result describing what changed.
    // If the fault cannot be applied (e.g. data too short), returns Err(UNSUPPORTED_FORMAT).
    [[nodiscard]] Result<FaultInjectionResult>
    inject_audio_fault(std::vector<uint8_t>& data, const FaultInjectionSpec& spec) const;

    // -----------------------------------------------------------------------
    // Whisper JSON fault injection (operates on JSON strings)
    // -----------------------------------------------------------------------

    [[nodiscard]] Result<FaultInjectionResult>
    inject_whisper_fault(std::string& json, const FaultInjectionSpec& spec) const;

    // -----------------------------------------------------------------------
    // GPT-4o JSON fault injection
    // -----------------------------------------------------------------------

    [[nodiscard]] Result<FaultInjectionResult>
    inject_gpt4o_fault(std::string& json, const FaultInjectionSpec& spec) const;

    // -----------------------------------------------------------------------
    // State machine fault injection (operates on event byte sequence)
    // -----------------------------------------------------------------------

    [[nodiscard]] Result<FaultInjectionResult>
    inject_state_fault(std::vector<uint8_t>& events, const FaultInjectionSpec& spec) const;

    // -----------------------------------------------------------------------
    // Replay — apply a fault to a fresh copy of data (non-destructive)
    // Returns (mutated_copy, result). Original is unchanged.
    // -----------------------------------------------------------------------

    [[nodiscard]] Result<std::pair<std::vector<uint8_t>, FaultInjectionResult>>
    replay_audio_fault(std::span<const uint8_t> original, const FaultInjectionSpec& spec) const;

    [[nodiscard]] Result<std::pair<std::string, FaultInjectionResult>>
    replay_whisper_fault(std::string_view original, const FaultInjectionSpec& spec) const;

    [[nodiscard]] Result<std::pair<std::string, FaultInjectionResult>>
    replay_gpt4o_fault(std::string_view original, const FaultInjectionSpec& spec) const;

    // -----------------------------------------------------------------------
    // Convenience: apply all 10 fault types in sequence to the same data.
    // Returns a vector of (FaultInjectionSpec, Result) pairs.
    // Useful for exhaustive resilience testing of a single valid input.
    // -----------------------------------------------------------------------

    [[nodiscard]] std::vector<std::pair<FaultInjectionSpec, Result<FaultInjectionResult>>>
    inject_all_audio_faults(std::span<const uint8_t> original) const;

    [[nodiscard]] std::vector<std::pair<FaultInjectionSpec, Result<FaultInjectionResult>>>
    inject_all_whisper_faults(std::string_view original) const;

    [[nodiscard]] std::vector<std::pair<FaultInjectionSpec, Result<FaultInjectionResult>>>
    inject_all_gpt4o_faults(std::string_view original) const;

    // -----------------------------------------------------------------------
    // Accessors
    // -----------------------------------------------------------------------

    uint64_t base_seed() const noexcept { return base_seed_; }

    // Human-readable name for a FaultType (for reports/logs).
    static std::string_view fault_type_name(FaultType ft) noexcept;

    // Which Python component does a given fault type stress?
    static std::string_view python_component_for(FaultType ft) noexcept;

private:
    uint64_t base_seed_;

    // Deterministic LCG: combine base_seed_ and spec.seed for position selection.
    uint64_t derive_position(const FaultInjectionSpec& spec, size_t max_val) const noexcept;

    // JSON helpers
    [[nodiscard]] static Result<FaultInjectionResult>
    inject_json_truncation(std::string& json, const FaultInjectionSpec& spec);

    [[nodiscard]] static Result<FaultInjectionResult>
    inject_json_negative_duration(std::string& json);

    [[nodiscard]] static Result<FaultInjectionResult>
    inject_json_remove_field(std::string& json, const FaultInjectionSpec& spec,
                             const std::vector<std::string>& required_fields);

    [[nodiscard]] static Result<FaultInjectionResult>
    inject_json_score_overflow(std::string& json);

    [[nodiscard]] static Result<FaultInjectionResult>
    inject_oversized_string(std::string& str, const FaultInjectionSpec& spec);
};

} // namespace hardening
