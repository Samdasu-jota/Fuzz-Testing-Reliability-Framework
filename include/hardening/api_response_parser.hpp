#pragma once

// api_response_parser.hpp — Schema-enforcing parser for LLM API responses.
//
// The Python pipeline's feedback_service.py calls GPT-4o with:
//   response_format={"type": "json_object"}
// and then does:
//   payload = json.loads(response.choices[0].message.content)
//   grammar_score = float(payload.get("scores", {}).get("grammar", 0))
//
// The problem: GPT-4o can return:
//   - Scores outside [0, 10] (hallucination)
//   - Missing required fields (model truncation under token pressure)
//   - Wrong types ("grammar": "excellent" instead of "grammar": 8.5)
//   - Null values where the Python code expects strings
//   - Arrays with thousands of elements (OOM risk)
//   - Partial JSON (timeout or streaming edge case)
//
// Similarly, Whisper's verbose_json response can contain:
//   - Negative duration (data corruption)
//   - 100k+ segment entries (DoS)
//   - avg_logprob > 0 (invalid confidence calculation)
//   - Truncated JSON (network timeout mid-stream)
//
// This C++ parser enforces the exact schemas the Python pipeline needs.
// Bugs found here = exact bugs that exist in the Python code.

#include "result.hpp"
#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace hardening {

// ---------------------------------------------------------------------------
// Whisper verbose_json response schema
// Mirrors Python's TranscriptionResult dataclass in transcription.py
// ---------------------------------------------------------------------------
struct WhisperSegment {
    int64_t     id;
    double      start;       // seconds from audio start
    double      end;         // seconds from audio start
    std::string text;        // segment text
    double      avg_logprob; // average log probability (≤ 0, better closer to 0)
    double      no_speech_prob;  // probability this segment is silence (0–1)
};

struct WhisperTranscriptionResult {
    std::string                  task;            // "transcribe" or "translate"
    std::string                  language;        // ISO 639-1 code (e.g., "en")
    double                       duration;        // Total audio duration in seconds
    std::string                  text;            // Full concatenated transcript
    std::vector<WhisperSegment>  segments;
    double                       avg_logprob;     // Average over all segments
    double                       no_speech_prob;  // Average silence probability
};

// Schema constraints — derived from OpenAI Whisper API spec and Python pipeline limits
struct WhisperConstraints {
    static constexpr double MIN_DURATION        =    0.0;
    static constexpr double MAX_DURATION        = 7200.0;  // 2 hours (pipeline limit: 5 min)
    static constexpr double MIN_AVG_LOGPROB     = -100.0;
    static constexpr double MAX_AVG_LOGPROB     =    0.0;  // Log prob is always ≤ 0
    static constexpr double MIN_NO_SPEECH_PROB  =    0.0;
    static constexpr double MAX_NO_SPEECH_PROB  =    1.0;
    static constexpr size_t MAX_TEXT_LENGTH     = 100000;
    static constexpr size_t MAX_SEGMENTS        =  10000;  // ~10hrs at 4s segments
    static constexpr size_t MAX_SEGMENT_TEXT    =   5000;
    static constexpr size_t MAX_LANGUAGE_LEN    =     10;
};

// ---------------------------------------------------------------------------
// GPT-4o structured feedback response schema
// Mirrors Python's FeedbackPayload in feedback_service.py
// ---------------------------------------------------------------------------
struct GPT4oScores {
    double grammar;        // 0.0–10.0
    double fluency;        // 0.0–10.0
    double pronunciation;  // 0.0–10.0
    double overall;        // 0.0–10.0
};

struct GPT4oMistake {
    std::string original;
    std::string corrected;
    std::string explanation;
    std::string category;  // "grammar" | "vocabulary" | "structure" | "word_choice"
};

struct GPT4oSlangAlternative {
    std::string phrase;
    std::string casual_alternative;
    std::string context_note;
};

struct GPT4oVocabSuggestion {
    std::string original_word;
    std::string better_word;
    std::string reason;
};

struct GPT4oFeedbackPayload {
    std::string                         transcript_corrected;
    std::vector<GPT4oMistake>           mistakes;
    std::string                         natural_version;
    std::vector<GPT4oSlangAlternative>  slang_alternatives;
    std::string                         pronunciation_notes;
    std::string                         fluency_notes;
    std::vector<GPT4oVocabSuggestion>   vocabulary_suggestions;
    std::string                         overall_summary;
    GPT4oScores                         scores;
    std::string                         model_used;
};

// Schema constraints — derived from Python feedback_service.py schema
struct GPT4oConstraints {
    static constexpr double MIN_SCORE     =   0.0;
    static constexpr double MAX_SCORE     =  10.0;
    static constexpr size_t MAX_MISTAKES  =   500;
    static constexpr size_t MAX_SLANG     =   100;
    static constexpr size_t MAX_VOCAB     =   100;
    static constexpr size_t MAX_FIELD_LEN = 10000;
    static constexpr size_t MAX_TEXT_LEN  = 50000;
};

// ---------------------------------------------------------------------------
// APIResponseParser
// ---------------------------------------------------------------------------
class APIResponseParser {
public:
    explicit APIResponseParser() = default;

    // -----------------------------------------------------------------------
    // Primary parse methods
    // -----------------------------------------------------------------------

    // Parse Whisper verbose_json response body
    [[nodiscard]] Result<WhisperTranscriptionResult>
    parse_whisper_response(std::string_view json_text) const;

    // Parse GPT-4o structured JSON feedback response
    [[nodiscard]] Result<GPT4oFeedbackPayload>
    parse_gpt4o_feedback(std::string_view json_text) const;

    // Parse a possibly truncated Whisper response (simulates API timeout).
    // Returns Err(PARTIAL_RESPONSE) if JSON is incomplete but valid up to truncation.
    [[nodiscard]] Result<WhisperTranscriptionResult>
    parse_whisper_partial(std::string_view incomplete_json) const;

    // -----------------------------------------------------------------------
    // Schema validation — returns list of all violations (not just first)
    // Used in tests to enumerate all the ways a response is malformed.
    // -----------------------------------------------------------------------
    [[nodiscard]] std::vector<Error>
    validate_whisper_schema(const nlohmann::json& doc) const;

    [[nodiscard]] std::vector<Error>
    validate_gpt4o_schema(const nlohmann::json& doc) const;

    // -----------------------------------------------------------------------
    // Safe field extraction helpers — used by fuzz targets and tests directly
    // -----------------------------------------------------------------------

    // Extract a double that must be in [min_val, max_val].
    // Returns Err(VALUE_OUT_OF_RANGE) if outside bounds.
    [[nodiscard]] Result<double>
    safe_get_bounded_double(const nlohmann::json& obj,
                             std::string_view key,
                             double min_val,
                             double max_val) const;

    // Extract a string with maximum length enforcement.
    [[nodiscard]] Result<std::string>
    safe_get_bounded_string(const nlohmann::json& obj,
                             std::string_view key,
                             size_t max_length) const;

    // Extract an array with maximum element count enforcement.
    [[nodiscard]] Result<const nlohmann::json*>
    safe_get_bounded_array(const nlohmann::json& obj,
                            std::string_view key,
                            size_t max_elements) const;

    // Extract a required field (returns Err(MISSING_REQUIRED_FIELD) if absent)
    [[nodiscard]] Result<const nlohmann::json*>
    safe_get_required(const nlohmann::json& obj, std::string_view key) const;

private:
    // Parse JSON bytes into nlohmann::json — wraps parse exceptions into Result
    [[nodiscard]] Result<nlohmann::json>
    parse_json_safely(std::string_view text) const;

    [[nodiscard]] Result<WhisperTranscriptionResult>
    extract_whisper_fields(const nlohmann::json& doc) const;

    [[nodiscard]] Result<WhisperSegment>
    parse_whisper_segment(const nlohmann::json& seg, size_t index) const;

    [[nodiscard]] Result<GPT4oFeedbackPayload>
    extract_gpt4o_fields(const nlohmann::json& doc) const;

    [[nodiscard]] Result<GPT4oMistake>
    parse_mistake(const nlohmann::json& obj) const;

    [[nodiscard]] Result<GPT4oSlangAlternative>
    parse_slang_alternative(const nlohmann::json& obj) const;

    [[nodiscard]] Result<GPT4oVocabSuggestion>
    parse_vocab_suggestion(const nlohmann::json& obj) const;

    [[nodiscard]] Result<GPT4oScores>
    parse_scores(const nlohmann::json& doc) const;

    [[nodiscard]] static bool is_valid_language_code(std::string_view lang) noexcept;
    [[nodiscard]] static bool is_valid_category(std::string_view cat) noexcept;
};

} // namespace hardening
