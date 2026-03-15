// src/fault_injector.cpp — FaultInjector implementation.
//
// All mutations are applied deterministically given (base_seed_ XOR spec.seed).
// The LCG used here (Knuth's multiplicative) is not cryptographically secure —
// that's intentional: reproducibility is the goal, not unpredictability.

#include "hardening/fault_injector.hpp"

#include <algorithm>
#include <array>
#include <cassert>
#include <cstring>
#include <regex>
#include <sstream>

namespace hardening {

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

// WAV: offsets for fields we inject into
static constexpr size_t WAV_MAGIC_OFFSET        = 0;   // "RIFF"
static constexpr size_t WAV_FMT_CHANNELS_OFFSET = 22;  // uint16_t num_channels
static constexpr size_t WAV_FMT_SAMPLERATE_OFFSET = 24; // uint32_t sample_rate
static constexpr size_t WAV_MIN_SIZE_FOR_FMT    = 36;  // bytes needed to reach fmt

// Scores in GPT-4o feedback JSON
static const std::vector<std::string> GPT4O_SCORE_FIELDS = {
    "grammar", "fluency", "pronunciation", "overall"
};

// Required fields in Whisper verbose_json response
static const std::vector<std::string> WHISPER_REQUIRED_FIELDS = {
    "text", "duration", "language", "segments"
};

// Required fields in GPT-4o feedback response
static const std::vector<std::string> GPT4O_REQUIRED_FIELDS = {
    "scores", "mistakes", "corrected_transcript", "overall_feedback"
};

// ---------------------------------------------------------------------------
// LCG — deterministic position derivation
// ---------------------------------------------------------------------------

uint64_t FaultInjector::derive_position(const FaultInjectionSpec& spec,
                                         size_t max_val) const noexcept {
    if (max_val == 0) return 0;
    // Combine both seeds then apply Knuth multiplicative hash
    uint64_t s = base_seed_ ^ spec.seed ^ (static_cast<uint64_t>(spec.fault_type) << 32);
    s ^= s >> 33;
    s *= 0xff51afd7ed558ccdULL;
    s ^= s >> 33;
    s *= 0xc4ceb9fe1a85ec53ULL;
    s ^= s >> 33;
    return s % static_cast<uint64_t>(max_val);
}

// ---------------------------------------------------------------------------
// Constructor
// ---------------------------------------------------------------------------

FaultInjector::FaultInjector(uint64_t base_seed) noexcept
    : base_seed_(base_seed) {}

// ---------------------------------------------------------------------------
// Static metadata
// ---------------------------------------------------------------------------

std::string_view FaultInjector::fault_type_name(FaultType ft) noexcept {
    switch (ft) {
        case FaultType::CORRUPT_WAV_MAGIC:         return "CORRUPT_WAV_MAGIC";
        case FaultType::TRUNCATE_WAV_HEADER:       return "TRUNCATE_WAV_HEADER";
        case FaultType::OVERFLOW_CHANNEL_COUNT:    return "OVERFLOW_CHANNEL_COUNT";
        case FaultType::INJECT_ZERO_SAMPLE_RATE:   return "INJECT_ZERO_SAMPLE_RATE";
        case FaultType::TRUNCATE_WHISPER_JSON:     return "TRUNCATE_WHISPER_JSON";
        case FaultType::INJECT_NEGATIVE_DURATION:  return "INJECT_NEGATIVE_DURATION";
        case FaultType::REMOVE_REQUIRED_FIELD:     return "REMOVE_REQUIRED_FIELD";
        case FaultType::INJECT_SCORE_OUT_OF_RANGE: return "INJECT_SCORE_OUT_OF_RANGE";
        case FaultType::INJECT_OVERSIZED_STRING:   return "INJECT_OVERSIZED_STRING";
        case FaultType::INJECT_INVALID_TRANSITION: return "INJECT_INVALID_TRANSITION";
        default:                                   return "UNKNOWN_FAULT";
    }
}

std::string_view FaultInjector::python_component_for(FaultType ft) noexcept {
    switch (ft) {
        case FaultType::CORRUPT_WAV_MAGIC:
        case FaultType::TRUNCATE_WAV_HEADER:
        case FaultType::OVERFLOW_CHANNEL_COUNT:
        case FaultType::INJECT_ZERO_SAMPLE_RATE:
            return "audio_processing.py::AudioProcessor";
        case FaultType::TRUNCATE_WHISPER_JSON:
        case FaultType::INJECT_NEGATIVE_DURATION:
            return "transcription.py::WhisperTranscriber";
        case FaultType::REMOVE_REQUIRED_FIELD:
        case FaultType::INJECT_SCORE_OUT_OF_RANGE:
            return "feedback_service.py::FeedbackGenerator";
        case FaultType::INJECT_OVERSIZED_STRING:
            return "transcript_normalizer (C++) / transcription.py";
        case FaultType::INJECT_INVALID_TRANSITION:
            return "pipeline_state_machine (C++) / celery_tasks.py";
        default:
            return "unknown";
    }
}

// ---------------------------------------------------------------------------
// Audio fault injection
// ---------------------------------------------------------------------------

Result<FaultInjectionResult>
FaultInjector::inject_audio_fault(std::vector<uint8_t>& data,
                                   const FaultInjectionSpec& spec) const {
    FaultInjectionResult res;
    res.fault_type = spec.fault_type;
    res.python_component = std::string(python_component_for(spec.fault_type));

    switch (spec.fault_type) {
        case FaultType::CORRUPT_WAV_MAGIC: {
            if (data.size() < 4) {
                return Result<FaultInjectionResult>::Err(
                    Error{ErrorCode::UNSUPPORTED_FORMAT,
                          "Data too short to corrupt WAV magic (need 4 bytes)"});
            }
            // Overwrite RIFF magic with 0xDE 0xAD 0xBE 0xEF
            const std::array<uint8_t, 4> garbage = {0xDE, 0xAD, 0xBE, 0xEF};
            std::copy(garbage.begin(), garbage.end(), data.begin() + WAV_MAGIC_OFFSET);
            res.success = true;
            res.mutation_offset = WAV_MAGIC_OFFSET;
            res.mutation_length = 4;
            res.description = "Overwrote RIFF magic bytes with 0xDEADBEEF";
            res.reproduce_hint = "data[0..4] = {0xDE, 0xAD, 0xBE, 0xEF}";
            return Result<FaultInjectionResult>::Ok(std::move(res));
        }

        case FaultType::TRUNCATE_WAV_HEADER: {
            if (data.size() < 8) {
                return Result<FaultInjectionResult>::Err(
                    Error{ErrorCode::UNSUPPORTED_FORMAT,
                          "Data too short to truncate WAV header"});
            }
            size_t trunc_at = spec.truncate_at_byte > 0
                ? std::min(spec.truncate_at_byte, data.size())
                : static_cast<size_t>(derive_position(spec, data.size() - 4)) + 4;
            // Ensure we don't truncate to less than 4 bytes (no point)
            trunc_at = std::max(trunc_at, size_t{4});

            const size_t original_size = data.size();
            data.resize(trunc_at);
            res.success = true;
            res.mutation_offset = trunc_at;
            res.mutation_length = original_size - trunc_at;
            res.description = "Truncated WAV data at byte " + std::to_string(trunc_at)
                              + " (removed " + std::to_string(res.mutation_length) + " bytes)";
            res.reproduce_hint = "data.resize(" + std::to_string(trunc_at) + ")";
            return Result<FaultInjectionResult>::Ok(std::move(res));
        }

        case FaultType::OVERFLOW_CHANNEL_COUNT: {
            if (data.size() < WAV_FMT_CHANNELS_OFFSET + 2) {
                return Result<FaultInjectionResult>::Err(
                    Error{ErrorCode::UNSUPPORTED_FORMAT,
                          "Data too short to inject channel count overflow (need 24 bytes)"});
            }
            // Write 0xFFFF (65535) as little-endian uint16_t at num_channels offset
            data[WAV_FMT_CHANNELS_OFFSET]     = 0xFF;
            data[WAV_FMT_CHANNELS_OFFSET + 1] = 0xFF;
            res.success = true;
            res.mutation_offset = WAV_FMT_CHANNELS_OFFSET;
            res.mutation_length = 2;
            res.description = "Set num_channels to 0xFFFF (65535) — arithmetic overflow bait";
            res.reproduce_hint = "data[22..24] = {0xFF, 0xFF}";
            return Result<FaultInjectionResult>::Ok(std::move(res));
        }

        case FaultType::INJECT_ZERO_SAMPLE_RATE: {
            if (data.size() < WAV_FMT_SAMPLERATE_OFFSET + 4) {
                return Result<FaultInjectionResult>::Err(
                    Error{ErrorCode::UNSUPPORTED_FORMAT,
                          "Data too short to inject zero sample rate (need 28 bytes)"});
            }
            // Write 0x00000000 as little-endian uint32_t
            data[WAV_FMT_SAMPLERATE_OFFSET]     = 0x00;
            data[WAV_FMT_SAMPLERATE_OFFSET + 1] = 0x00;
            data[WAV_FMT_SAMPLERATE_OFFSET + 2] = 0x00;
            data[WAV_FMT_SAMPLERATE_OFFSET + 3] = 0x00;
            res.success = true;
            res.mutation_offset = WAV_FMT_SAMPLERATE_OFFSET;
            res.mutation_length = 4;
            res.description = "Set sample_rate to 0 — division-by-zero bait";
            res.reproduce_hint = "data[24..28] = {0x00, 0x00, 0x00, 0x00}";
            return Result<FaultInjectionResult>::Ok(std::move(res));
        }

        case FaultType::INJECT_OVERSIZED_STRING: {
            // For audio: append spec.oversized_bytes of 0x00 (simulates OOM attempt)
            const size_t original_size = data.size();
            data.resize(original_size + spec.oversized_bytes, 0x00);
            res.success = true;
            res.mutation_offset = original_size;
            res.mutation_length = spec.oversized_bytes;
            res.description = "Appended " + std::to_string(spec.oversized_bytes)
                              + " zero bytes to audio data (OOM bait)";
            res.reproduce_hint = "data.resize(data.size() + "
                                + std::to_string(spec.oversized_bytes) + ", 0x00)";
            return Result<FaultInjectionResult>::Ok(std::move(res));
        }

        default:
            return Result<FaultInjectionResult>::Err(
                Error{ErrorCode::UNSUPPORTED_FORMAT,
                      "Fault type not applicable to audio data"});
    }
}

// ---------------------------------------------------------------------------
// JSON helpers (shared by Whisper and GPT-4o)
// ---------------------------------------------------------------------------

Result<FaultInjectionResult>
FaultInjector::inject_json_truncation(std::string& json,
                                       const FaultInjectionSpec& spec) {
    if (json.size() < 4) {
        return Result<FaultInjectionResult>::Err(
            Error{ErrorCode::MALFORMED_JSON, "JSON too short to truncate"});
    }
    size_t trunc_at = spec.truncate_at_byte > 0
        ? std::min(spec.truncate_at_byte, json.size())
        : json.size() / 2;  // Default: truncate at midpoint

    const size_t original_size = json.size();
    json.resize(trunc_at);

    FaultInjectionResult res;
    res.success = true;
    res.fault_type = spec.fault_type;
    res.mutation_offset = trunc_at;
    res.mutation_length = original_size - trunc_at;
    res.description = "Truncated JSON at byte " + std::to_string(trunc_at)
                     + " (removed " + std::to_string(res.mutation_length) + " bytes)";
    res.reproduce_hint = "json.resize(" + std::to_string(trunc_at) + ")";
    res.python_component = std::string(python_component_for(spec.fault_type));
    return Result<FaultInjectionResult>::Ok(std::move(res));
}

Result<FaultInjectionResult>
FaultInjector::inject_json_negative_duration(std::string& json) {
    // Find "duration": <number> and replace value with -1.0
    // Simple string-level replacement — does not require a JSON parser,
    // which ensures the injection works even on partially-malformed JSON.
    static const std::regex duration_re(R"("duration"\s*:\s*[0-9.eE+\-]+)");
    std::string replacement = "\"duration\": -1.0";
    std::string result_json = std::regex_replace(json, duration_re, replacement,
                                                  std::regex_constants::format_first_only);

    if (result_json == json) {
        return Result<FaultInjectionResult>::Err(
            Error{ErrorCode::MISSING_REQUIRED_FIELD,
                  "No 'duration' field found in JSON — cannot inject negative duration"});
    }

    json = std::move(result_json);
    FaultInjectionResult res;
    res.success = true;
    res.fault_type = FaultType::INJECT_NEGATIVE_DURATION;
    res.mutation_offset = 0;  // Regex doesn't give us offset cheaply
    res.mutation_length = 0;
    res.description = "Replaced 'duration' field value with -1.0";
    res.reproduce_hint = "Set JSON[\"duration\"] = -1.0";
    res.python_component = std::string(python_component_for(FaultType::INJECT_NEGATIVE_DURATION));
    return Result<FaultInjectionResult>::Ok(std::move(res));
}

Result<FaultInjectionResult>
FaultInjector::inject_json_remove_field(std::string& json,
                                         const FaultInjectionSpec& spec,
                                         const std::vector<std::string>& required_fields) {
    if (required_fields.empty()) {
        return Result<FaultInjectionResult>::Err(
            Error{ErrorCode::UNSUPPORTED_FORMAT, "No required fields provided"});
    }
    const size_t field_idx = spec.field_index % required_fields.size();
    const std::string& field = required_fields[field_idx];

    // Match the field with its value (handles string, number, array, object values)
    // Pattern: "field": <value> including trailing comma if present
    std::string pattern = "\"" + field + "\"\\s*:";

    // Find the key position
    const size_t key_pos = json.find("\"" + field + "\"");
    if (key_pos == std::string::npos) {
        return Result<FaultInjectionResult>::Err(
            Error{ErrorCode::MISSING_REQUIRED_FIELD,
                  "Field '" + field + "' not found in JSON"});
    }

    // Find the colon after the key
    size_t colon_pos = json.find(':', key_pos);
    if (colon_pos == std::string::npos) {
        return Result<FaultInjectionResult>::Err(
            Error{ErrorCode::MALFORMED_JSON, "Malformed JSON: no colon after key"});
    }

    // Find the end of the value by simple brace/bracket counting
    // Skip whitespace after colon
    size_t val_start = colon_pos + 1;
    while (val_start < json.size() && std::isspace(static_cast<unsigned char>(json[val_start]))) {
        ++val_start;
    }

    size_t val_end = val_start;
    if (val_start < json.size()) {
        char opener = json[val_start];
        if (opener == '"') {
            // String value — find closing quote (handle escapes)
            val_end = val_start + 1;
            while (val_end < json.size()) {
                if (json[val_end] == '\\') { val_end += 2; continue; }
                if (json[val_end] == '"') { ++val_end; break; }
                ++val_end;
            }
        } else if (opener == '[' || opener == '{') {
            // Array or object — count nesting
            int depth = 0;
            val_end = val_start;
            while (val_end < json.size()) {
                char c = json[val_end];
                if (c == '[' || c == '{') ++depth;
                else if (c == ']' || c == '}') { if (--depth == 0) { ++val_end; break; } }
                else if (c == '"') { // Skip over string content
                    ++val_end;
                    while (val_end < json.size()) {
                        if (json[val_end] == '\\') { val_end += 2; continue; }
                        if (json[val_end] == '"') break;
                        ++val_end;
                    }
                }
                ++val_end;
            }
        } else {
            // Number, bool, null — find end (comma or brace)
            val_end = val_start;
            while (val_end < json.size()
                   && json[val_end] != ','
                   && json[val_end] != '}'
                   && json[val_end] != ']') {
                ++val_end;
            }
            // Trim trailing whitespace
            while (val_end > val_start
                   && std::isspace(static_cast<unsigned char>(json[val_end - 1]))) {
                --val_end;
            }
        }
    }

    // Remove from key_start to val_end, plus an adjacent comma if present
    size_t remove_start = key_pos;
    size_t remove_end   = val_end;

    // Remove trailing comma after value
    if (remove_end < json.size() && json[remove_end] == ',') ++remove_end;
    // Or remove leading comma before key
    else if (remove_start > 0 && json[remove_start - 1] == ',') --remove_start;

    const size_t removed_len = remove_end - remove_start;
    json.erase(remove_start, removed_len);

    FaultInjectionResult res;
    res.success = true;
    res.fault_type = spec.fault_type;
    res.mutation_offset = remove_start;
    res.mutation_length = removed_len;
    res.description = "Removed required field '" + field + "' from JSON";
    res.reproduce_hint = "Remove key \"" + field + "\" from JSON object";
    res.python_component = std::string(python_component_for(spec.fault_type));
    return Result<FaultInjectionResult>::Ok(std::move(res));
}

Result<FaultInjectionResult>
FaultInjector::inject_json_score_overflow(std::string& json) {
    // Find the first score field and replace its value with 99.9
    for (const auto& field : GPT4O_SCORE_FIELDS) {
        const size_t key_pos = json.find("\"" + field + "\"");
        if (key_pos == std::string::npos) continue;

        size_t colon_pos = json.find(':', key_pos);
        if (colon_pos == std::string::npos) continue;

        // Skip whitespace after colon
        size_t val_start = colon_pos + 1;
        while (val_start < json.size()
               && std::isspace(static_cast<unsigned char>(json[val_start]))) {
            ++val_start;
        }

        // Find end of numeric value
        size_t val_end = val_start;
        while (val_end < json.size()
               && (std::isdigit(static_cast<unsigned char>(json[val_end]))
                   || json[val_end] == '.' || json[val_end] == '-'
                   || json[val_end] == 'e' || json[val_end] == 'E'
                   || json[val_end] == '+')) {
            ++val_end;
        }

        if (val_end == val_start) continue;  // Not a numeric value

        json.replace(val_start, val_end - val_start, "99.9");

        FaultInjectionResult res;
        res.success = true;
        res.fault_type = FaultType::INJECT_SCORE_OUT_OF_RANGE;
        res.mutation_offset = val_start;
        res.mutation_length = val_end - val_start;
        res.description = "Replaced '" + field + "' score with 99.9 (exceeds MAX_SCORE=10)";
        res.reproduce_hint = "Set JSON[\"scores\"][\"" + field + "\"] = 99.9";
        res.python_component = std::string(
            python_component_for(FaultType::INJECT_SCORE_OUT_OF_RANGE));
        return Result<FaultInjectionResult>::Ok(std::move(res));
    }

    return Result<FaultInjectionResult>::Err(
        Error{ErrorCode::MISSING_REQUIRED_FIELD,
              "No score fields found in JSON — cannot inject score overflow"});
}

Result<FaultInjectionResult>
FaultInjector::inject_oversized_string(std::string& str, const FaultInjectionSpec& spec) {
    const size_t original_size = str.size();
    str.append(spec.oversized_bytes, 'A');

    FaultInjectionResult res;
    res.success = true;
    res.fault_type = FaultType::INJECT_OVERSIZED_STRING;
    res.mutation_offset = original_size;
    res.mutation_length = spec.oversized_bytes;
    res.description = "Appended " + std::to_string(spec.oversized_bytes)
                     + " 'A' bytes to string (OOM / length-check bait)";
    res.reproduce_hint = "str.append(" + std::to_string(spec.oversized_bytes) + ", 'A')";
    res.python_component = std::string(python_component_for(FaultType::INJECT_OVERSIZED_STRING));
    return Result<FaultInjectionResult>::Ok(std::move(res));
}

// ---------------------------------------------------------------------------
// Whisper JSON fault injection
// ---------------------------------------------------------------------------

Result<FaultInjectionResult>
FaultInjector::inject_whisper_fault(std::string& json,
                                     const FaultInjectionSpec& spec) const {
    switch (spec.fault_type) {
        case FaultType::TRUNCATE_WHISPER_JSON:
            return inject_json_truncation(json, spec);

        case FaultType::INJECT_NEGATIVE_DURATION:
            return inject_json_negative_duration(json);

        case FaultType::REMOVE_REQUIRED_FIELD:
            return inject_json_remove_field(json, spec, WHISPER_REQUIRED_FIELDS);

        case FaultType::INJECT_OVERSIZED_STRING:
            return inject_oversized_string(json, spec);

        default:
            return Result<FaultInjectionResult>::Err(
                Error{ErrorCode::UNSUPPORTED_FORMAT,
                      "Fault type not applicable to Whisper JSON"});
    }
}

// ---------------------------------------------------------------------------
// GPT-4o JSON fault injection
// ---------------------------------------------------------------------------

Result<FaultInjectionResult>
FaultInjector::inject_gpt4o_fault(std::string& json,
                                   const FaultInjectionSpec& spec) const {
    switch (spec.fault_type) {
        case FaultType::TRUNCATE_WHISPER_JSON:  // Reuse truncation logic
            return inject_json_truncation(json, spec);

        case FaultType::REMOVE_REQUIRED_FIELD:
            return inject_json_remove_field(json, spec, GPT4O_REQUIRED_FIELDS);

        case FaultType::INJECT_SCORE_OUT_OF_RANGE:
            return inject_json_score_overflow(json);

        case FaultType::INJECT_OVERSIZED_STRING:
            return inject_oversized_string(json, spec);

        default:
            return Result<FaultInjectionResult>::Err(
                Error{ErrorCode::UNSUPPORTED_FORMAT,
                      "Fault type not applicable to GPT-4o JSON"});
    }
}

// ---------------------------------------------------------------------------
// State machine fault injection
// ---------------------------------------------------------------------------

Result<FaultInjectionResult>
FaultInjector::inject_state_fault(std::vector<uint8_t>& events,
                                   const FaultInjectionSpec& spec) const {
    if (spec.fault_type != FaultType::INJECT_INVALID_TRANSITION) {
        return Result<FaultInjectionResult>::Err(
            Error{ErrorCode::UNSUPPORTED_FORMAT,
                  "Only INJECT_INVALID_TRANSITION is applicable to event sequences"});
    }

    // Insert an out-of-range event byte (0xFF = guaranteed invalid PipelineEvent)
    // at a deterministic position.
    size_t insert_pos = events.empty()
        ? 0
        : static_cast<size_t>(derive_position(spec, events.size() + 1));

    events.insert(events.begin() + static_cast<std::ptrdiff_t>(insert_pos), 0xFF);

    FaultInjectionResult res;
    res.success = true;
    res.fault_type = spec.fault_type;
    res.mutation_offset = insert_pos;
    res.mutation_length = 1;
    res.description = "Inserted invalid event byte 0xFF at position "
                     + std::to_string(insert_pos);
    res.reproduce_hint = "events.insert(events.begin() + "
                        + std::to_string(insert_pos) + ", 0xFF)";
    res.python_component = std::string(python_component_for(spec.fault_type));
    return Result<FaultInjectionResult>::Ok(std::move(res));
}

// ---------------------------------------------------------------------------
// Replay helpers (non-destructive)
// ---------------------------------------------------------------------------

Result<std::pair<std::vector<uint8_t>, FaultInjectionResult>>
FaultInjector::replay_audio_fault(std::span<const uint8_t> original,
                                   const FaultInjectionSpec& spec) const {
    std::vector<uint8_t> copy(original.begin(), original.end());
    auto result = inject_audio_fault(copy, spec);
    if (result.is_err()) {
        return Result<std::pair<std::vector<uint8_t>, FaultInjectionResult>>::Err(
            result.error());
    }
    return Result<std::pair<std::vector<uint8_t>, FaultInjectionResult>>::Ok(
        {std::move(copy), result.value()});
}

Result<std::pair<std::string, FaultInjectionResult>>
FaultInjector::replay_whisper_fault(std::string_view original,
                                     const FaultInjectionSpec& spec) const {
    std::string copy(original);
    auto result = inject_whisper_fault(copy, spec);
    if (result.is_err()) {
        return Result<std::pair<std::string, FaultInjectionResult>>::Err(result.error());
    }
    return Result<std::pair<std::string, FaultInjectionResult>>::Ok(
        {std::move(copy), result.value()});
}

Result<std::pair<std::string, FaultInjectionResult>>
FaultInjector::replay_gpt4o_fault(std::string_view original,
                                   const FaultInjectionSpec& spec) const {
    std::string copy(original);
    auto result = inject_gpt4o_fault(copy, spec);
    if (result.is_err()) {
        return Result<std::pair<std::string, FaultInjectionResult>>::Err(result.error());
    }
    return Result<std::pair<std::string, FaultInjectionResult>>::Ok(
        {std::move(copy), result.value()});
}

// ---------------------------------------------------------------------------
// inject_all_* convenience methods
// ---------------------------------------------------------------------------

std::vector<std::pair<FaultInjectionSpec, Result<FaultInjectionResult>>>
FaultInjector::inject_all_audio_faults(std::span<const uint8_t> original) const {
    const std::vector<FaultType> audio_faults = {
        FaultType::CORRUPT_WAV_MAGIC,
        FaultType::TRUNCATE_WAV_HEADER,
        FaultType::OVERFLOW_CHANNEL_COUNT,
        FaultType::INJECT_ZERO_SAMPLE_RATE,
        FaultType::INJECT_OVERSIZED_STRING,
    };

    std::vector<std::pair<FaultInjectionSpec, Result<FaultInjectionResult>>> results;
    results.reserve(audio_faults.size());

    for (FaultType ft : audio_faults) {
        FaultInjectionSpec spec;
        spec.fault_type = ft;
        spec.seed = static_cast<uint64_t>(ft);
        results.emplace_back(spec, replay_audio_fault(original, spec)
            .and_then([](auto& p) {
                return Result<FaultInjectionResult>::Ok(std::move(p.second));
            }));
    }
    return results;
}

std::vector<std::pair<FaultInjectionSpec, Result<FaultInjectionResult>>>
FaultInjector::inject_all_whisper_faults(std::string_view original) const {
    const std::vector<FaultType> whisper_faults = {
        FaultType::TRUNCATE_WHISPER_JSON,
        FaultType::INJECT_NEGATIVE_DURATION,
        FaultType::REMOVE_REQUIRED_FIELD,
        FaultType::INJECT_OVERSIZED_STRING,
    };

    std::vector<std::pair<FaultInjectionSpec, Result<FaultInjectionResult>>> results;
    results.reserve(whisper_faults.size());

    for (FaultType ft : whisper_faults) {
        FaultInjectionSpec spec;
        spec.fault_type = ft;
        spec.seed = static_cast<uint64_t>(ft);
        results.emplace_back(spec, replay_whisper_fault(original, spec)
            .and_then([](auto& p) {
                return Result<FaultInjectionResult>::Ok(std::move(p.second));
            }));
    }
    return results;
}

std::vector<std::pair<FaultInjectionSpec, Result<FaultInjectionResult>>>
FaultInjector::inject_all_gpt4o_faults(std::string_view original) const {
    const std::vector<FaultType> gpt4o_faults = {
        FaultType::TRUNCATE_WHISPER_JSON,   // reuses truncation
        FaultType::REMOVE_REQUIRED_FIELD,
        FaultType::INJECT_SCORE_OUT_OF_RANGE,
        FaultType::INJECT_OVERSIZED_STRING,
    };

    std::vector<std::pair<FaultInjectionSpec, Result<FaultInjectionResult>>> results;
    results.reserve(gpt4o_faults.size());

    for (FaultType ft : gpt4o_faults) {
        FaultInjectionSpec spec;
        spec.fault_type = ft;
        spec.seed = static_cast<uint64_t>(ft);
        results.emplace_back(spec, replay_gpt4o_fault(original, spec)
            .and_then([](auto& p) {
                return Result<FaultInjectionResult>::Ok(std::move(p.second));
            }));
    }
    return results;
}

} // namespace hardening
