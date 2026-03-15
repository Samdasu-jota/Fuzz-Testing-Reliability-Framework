#include "hardening/api_response_parser.hpp"
#include <stdexcept>

namespace hardening {

// ---------------------------------------------------------------------------
// JSON parse wrapper — converts nlohmann exceptions to Result<>
// ---------------------------------------------------------------------------
Result<nlohmann::json>
APIResponseParser::parse_json_safely(std::string_view text) const {
    if (text.empty()) {
        return Result<nlohmann::json>::Err(
            Error{ErrorCode::MALFORMED_JSON,
                  "Empty JSON input"});
    }
    try {
        return Result<nlohmann::json>::Ok(
            nlohmann::json::parse(text, nullptr, /*allow_exceptions=*/true));
    } catch (const nlohmann::json::parse_error& e) {
        return Result<nlohmann::json>::Err(
            Error{ErrorCode::MALFORMED_JSON,
                  std::string("JSON parse error: ") + e.what(),
                  "byte offset " + std::to_string(e.byte)});
    } catch (const std::exception& e) {
        return Result<nlohmann::json>::Err(
            Error{ErrorCode::MALFORMED_JSON,
                  std::string("Unexpected exception during JSON parse: ") + e.what()});
    }
}

// ---------------------------------------------------------------------------
// Safe field extraction helpers
// ---------------------------------------------------------------------------
Result<const nlohmann::json*>
APIResponseParser::safe_get_required(const nlohmann::json& obj,
                                      std::string_view key) const {
    auto it = obj.find(std::string(key));
    if (it == obj.end()) {
        return Result<const nlohmann::json*>::Err(
            Error{ErrorCode::MISSING_REQUIRED_FIELD,
                  "Required field missing",
                  std::string(key)});
    }
    return Result<const nlohmann::json*>::Ok(&(*it));
}

Result<double>
APIResponseParser::safe_get_bounded_double(const nlohmann::json& obj,
                                            std::string_view key,
                                            double min_val,
                                            double max_val) const {
    auto field_result = safe_get_required(obj, key);
    if (field_result.is_err()) return Result<double>::Err(field_result.error());

    const nlohmann::json* field = field_result.value();
    if (!field->is_number()) {
        return Result<double>::Err(
            Error{ErrorCode::TYPE_MISMATCH,
                  "Field is not a number",
                  std::string(key) + " is " + std::string(field->type_name())});
    }

    double val = field->get<double>();

    if (val < min_val || val > max_val) {
        return Result<double>::Err(
            Error{ErrorCode::VALUE_OUT_OF_RANGE,
                  "Field value out of expected range",
                  std::string(key) + "=" + std::to_string(val) +
                      " expected [" + std::to_string(min_val) + ", " +
                      std::to_string(max_val) + "]"});
    }
    return Result<double>::Ok(val);
}

Result<std::string>
APIResponseParser::safe_get_bounded_string(const nlohmann::json& obj,
                                            std::string_view key,
                                            size_t max_length) const {
    auto field_result = safe_get_required(obj, key);
    if (field_result.is_err()) return Result<std::string>::Err(field_result.error());

    const nlohmann::json* field = field_result.value();
    if (!field->is_string()) {
        return Result<std::string>::Err(
            Error{ErrorCode::TYPE_MISMATCH,
                  "Field is not a string",
                  std::string(key) + " is " + std::string(field->type_name())});
    }

    std::string val = field->get<std::string>();
    if (val.size() > max_length) {
        return Result<std::string>::Err(
            Error{ErrorCode::ARRAY_BOUNDS_EXCEEDED,
                  "String field exceeds maximum length",
                  std::string(key) + " length=" + std::to_string(val.size()) +
                      " max=" + std::to_string(max_length)});
    }
    return Result<std::string>::Ok(std::move(val));
}

Result<const nlohmann::json*>
APIResponseParser::safe_get_bounded_array(const nlohmann::json& obj,
                                           std::string_view key,
                                           size_t max_elements) const {
    auto field_result = safe_get_required(obj, key);
    if (field_result.is_err()) return Result<const nlohmann::json*>::Err(field_result.error());

    const nlohmann::json* field = field_result.value();
    if (!field->is_array()) {
        return Result<const nlohmann::json*>::Err(
            Error{ErrorCode::TYPE_MISMATCH,
                  "Field is not an array",
                  std::string(key) + " is " + std::string(field->type_name())});
    }
    if (field->size() > max_elements) {
        return Result<const nlohmann::json*>::Err(
            Error{ErrorCode::ARRAY_BOUNDS_EXCEEDED,
                  "Array exceeds maximum element count",
                  std::string(key) + " size=" + std::to_string(field->size()) +
                      " max=" + std::to_string(max_elements)});
    }
    return Result<const nlohmann::json*>::Ok(field);
}

// ---------------------------------------------------------------------------
// Static validators
// ---------------------------------------------------------------------------
bool APIResponseParser::is_valid_language_code(std::string_view lang) noexcept {
    // ISO 639-1: 2-letter codes, occasionally 3-letter (ISO 639-2)
    return lang.size() >= 2 && lang.size() <= 8;
}

bool APIResponseParser::is_valid_category(std::string_view cat) noexcept {
    return cat == "grammar"    || cat == "vocabulary" ||
           cat == "structure"  || cat == "word_choice";
}

// ---------------------------------------------------------------------------
// Whisper segment parser
// ---------------------------------------------------------------------------
Result<WhisperSegment>
APIResponseParser::parse_whisper_segment(const nlohmann::json& seg,
                                          size_t index) const {
    if (!seg.is_object()) {
        return Result<WhisperSegment>::Err(
            Error{ErrorCode::TYPE_MISMATCH,
                  "Segment is not an object",
                  "segments[" + std::to_string(index) + "]"});
    }

    WhisperSegment s{};

    // id (optional in some Whisper versions)
    if (auto it = seg.find("id"); it != seg.end() && it->is_number()) {
        s.id = it->get<int64_t>();
    }

    // start/end times
    {
        auto r = safe_get_bounded_double(seg, "start",
                                          WhisperConstraints::MIN_DURATION,
                                          WhisperConstraints::MAX_DURATION);
        if (r.is_err()) return Result<WhisperSegment>::Err(r.error());
        s.start = r.value();
    }
    {
        auto r = safe_get_bounded_double(seg, "end",
                                          WhisperConstraints::MIN_DURATION,
                                          WhisperConstraints::MAX_DURATION);
        if (r.is_err()) return Result<WhisperSegment>::Err(r.error());
        s.end = r.value();
    }

    // start must be <= end
    if (s.start > s.end) {
        return Result<WhisperSegment>::Err(
            Error{ErrorCode::SCHEMA_VIOLATION,
                  "Segment start > end",
                  "start=" + std::to_string(s.start) + " end=" + std::to_string(s.end)});
    }

    // text
    {
        auto r = safe_get_bounded_string(seg, "text",
                                          WhisperConstraints::MAX_SEGMENT_TEXT);
        if (r.is_err()) return Result<WhisperSegment>::Err(r.error());
        s.text = std::move(r.value());
    }

    // avg_logprob (optional)
    if (auto it = seg.find("avg_logprob"); it != seg.end()) {
        if (!it->is_number()) {
            return Result<WhisperSegment>::Err(
                Error{ErrorCode::TYPE_MISMATCH, "avg_logprob is not a number"});
        }
        double logprob = it->get<double>();
        if (logprob > WhisperConstraints::MAX_AVG_LOGPROB) {
            return Result<WhisperSegment>::Err(
                Error{ErrorCode::VALUE_OUT_OF_RANGE,
                      "avg_logprob must be <= 0",
                      std::to_string(logprob)});
        }
        s.avg_logprob = logprob;
    }

    // no_speech_prob (optional)
    if (auto it = seg.find("no_speech_prob"); it != seg.end()) {
        if (!it->is_number()) {
            return Result<WhisperSegment>::Err(
                Error{ErrorCode::TYPE_MISMATCH, "no_speech_prob is not a number"});
        }
        double nsp = it->get<double>();
        if (nsp < 0.0 || nsp > 1.0) {
            return Result<WhisperSegment>::Err(
                Error{ErrorCode::VALUE_OUT_OF_RANGE,
                      "no_speech_prob must be in [0, 1]",
                      std::to_string(nsp)});
        }
        s.no_speech_prob = nsp;
    }

    return Result<WhisperSegment>::Ok(std::move(s));
}

// ---------------------------------------------------------------------------
// Whisper response extraction
// ---------------------------------------------------------------------------
Result<WhisperTranscriptionResult>
APIResponseParser::extract_whisper_fields(const nlohmann::json& doc) const {
    if (!doc.is_object()) {
        return Result<WhisperTranscriptionResult>::Err(
            Error{ErrorCode::SCHEMA_VIOLATION, "Whisper response is not a JSON object"});
    }

    WhisperTranscriptionResult result{};

    // text (required)
    {
        auto r = safe_get_bounded_string(doc, "text", WhisperConstraints::MAX_TEXT_LENGTH);
        if (r.is_err()) return Result<WhisperTranscriptionResult>::Err(r.error());
        result.text = std::move(r.value());
    }

    // duration (required)
    {
        auto r = safe_get_bounded_double(doc, "duration",
                                          WhisperConstraints::MIN_DURATION,
                                          WhisperConstraints::MAX_DURATION);
        if (r.is_err()) return Result<WhisperTranscriptionResult>::Err(r.error());
        result.duration = r.value();
    }

    // language (required)
    {
        auto r = safe_get_bounded_string(doc, "language",
                                          WhisperConstraints::MAX_LANGUAGE_LEN);
        if (r.is_err()) return Result<WhisperTranscriptionResult>::Err(r.error());
        if (!is_valid_language_code(r.value())) {
            return Result<WhisperTranscriptionResult>::Err(
                Error{ErrorCode::SCHEMA_VIOLATION,
                      "Invalid language code",
                      r.value()});
        }
        result.language = std::move(r.value());
    }

    // task (optional, default "transcribe")
    if (auto it = doc.find("task"); it != doc.end() && it->is_string()) {
        result.task = it->get<std::string>();
    } else {
        result.task = "transcribe";
    }

    // segments (required)
    {
        auto r = safe_get_bounded_array(doc, "segments",
                                         WhisperConstraints::MAX_SEGMENTS);
        if (r.is_err()) return Result<WhisperTranscriptionResult>::Err(r.error());

        const nlohmann::json& segs = *r.value();
        result.segments.reserve(segs.size());

        for (size_t i = 0; i < segs.size(); i++) {
            auto seg_result = parse_whisper_segment(segs[i], i);
            if (seg_result.is_err()) {
                return Result<WhisperTranscriptionResult>::Err(seg_result.error());
            }
            result.segments.push_back(std::move(seg_result.value()));
        }
    }

    // avg_logprob (optional)
    if (auto it = doc.find("avg_logprob"); it != doc.end() && it->is_number()) {
        result.avg_logprob = it->get<double>();
        if (result.avg_logprob > 0.0) {
            return Result<WhisperTranscriptionResult>::Err(
                Error{ErrorCode::VALUE_OUT_OF_RANGE,
                      "avg_logprob must be <= 0",
                      std::to_string(result.avg_logprob)});
        }
    }

    return Result<WhisperTranscriptionResult>::Ok(std::move(result));
}

// ---------------------------------------------------------------------------
// GPT-4o mistake/slang/vocab parsers
// ---------------------------------------------------------------------------
Result<GPT4oMistake>
APIResponseParser::parse_mistake(const nlohmann::json& obj) const {
    if (!obj.is_object()) {
        return Result<GPT4oMistake>::Err(
            Error{ErrorCode::TYPE_MISMATCH, "Mistake is not an object"});
    }
    GPT4oMistake m{};
    {
        auto r = safe_get_bounded_string(obj, "original", GPT4oConstraints::MAX_FIELD_LEN);
        if (r.is_err()) return Result<GPT4oMistake>::Err(r.error());
        m.original = std::move(r.value());
    }
    {
        auto r = safe_get_bounded_string(obj, "corrected", GPT4oConstraints::MAX_FIELD_LEN);
        if (r.is_err()) return Result<GPT4oMistake>::Err(r.error());
        m.corrected = std::move(r.value());
    }
    {
        auto r = safe_get_bounded_string(obj, "explanation", GPT4oConstraints::MAX_FIELD_LEN);
        if (r.is_err()) return Result<GPT4oMistake>::Err(r.error());
        m.explanation = std::move(r.value());
    }
    // category is optional
    if (auto it = obj.find("category"); it != obj.end() && it->is_string()) {
        m.category = it->get<std::string>();
    }
    return Result<GPT4oMistake>::Ok(std::move(m));
}

Result<GPT4oSlangAlternative>
APIResponseParser::parse_slang_alternative(const nlohmann::json& obj) const {
    if (!obj.is_object()) {
        return Result<GPT4oSlangAlternative>::Err(
            Error{ErrorCode::TYPE_MISMATCH, "Slang alternative is not an object"});
    }
    GPT4oSlangAlternative s{};
    {
        auto r = safe_get_bounded_string(obj, "phrase", GPT4oConstraints::MAX_FIELD_LEN);
        if (r.is_err()) return Result<GPT4oSlangAlternative>::Err(r.error());
        s.phrase = std::move(r.value());
    }
    {
        auto r = safe_get_bounded_string(obj, "casual_alternative", GPT4oConstraints::MAX_FIELD_LEN);
        if (r.is_err()) return Result<GPT4oSlangAlternative>::Err(r.error());
        s.casual_alternative = std::move(r.value());
    }
    if (auto it = obj.find("context_note"); it != obj.end() && it->is_string()) {
        s.context_note = it->get<std::string>().substr(0, GPT4oConstraints::MAX_FIELD_LEN);
    }
    return Result<GPT4oSlangAlternative>::Ok(std::move(s));
}

Result<GPT4oVocabSuggestion>
APIResponseParser::parse_vocab_suggestion(const nlohmann::json& obj) const {
    if (!obj.is_object()) {
        return Result<GPT4oVocabSuggestion>::Err(
            Error{ErrorCode::TYPE_MISMATCH, "Vocab suggestion is not an object"});
    }
    GPT4oVocabSuggestion v{};
    {
        auto r = safe_get_bounded_string(obj, "original_word", GPT4oConstraints::MAX_FIELD_LEN);
        if (r.is_err()) return Result<GPT4oVocabSuggestion>::Err(r.error());
        v.original_word = std::move(r.value());
    }
    {
        auto r = safe_get_bounded_string(obj, "better_word", GPT4oConstraints::MAX_FIELD_LEN);
        if (r.is_err()) return Result<GPT4oVocabSuggestion>::Err(r.error());
        v.better_word = std::move(r.value());
    }
    if (auto it = obj.find("reason"); it != obj.end() && it->is_string()) {
        v.reason = it->get<std::string>().substr(0, GPT4oConstraints::MAX_FIELD_LEN);
    }
    return Result<GPT4oVocabSuggestion>::Ok(std::move(v));
}

Result<GPT4oScores>
APIResponseParser::parse_scores(const nlohmann::json& doc) const {
    auto scores_it = doc.find("scores");
    if (scores_it == doc.end() || !scores_it->is_object()) {
        return Result<GPT4oScores>::Err(
            Error{ErrorCode::MISSING_REQUIRED_FIELD,
                  "Required 'scores' object missing or not an object"});
    }
    const nlohmann::json& scores = *scores_it;

    GPT4oScores s{};
    for (auto [field_name, field_ref] : std::initializer_list<std::pair<std::string_view, double*>>{
            {"grammar",       &s.grammar},
            {"fluency",       &s.fluency},
            {"pronunciation", &s.pronunciation},
            {"overall",       &s.overall}}) {
        auto r = safe_get_bounded_double(scores, field_name,
                                          GPT4oConstraints::MIN_SCORE,
                                          GPT4oConstraints::MAX_SCORE);
        if (r.is_err()) return Result<GPT4oScores>::Err(r.error());
        *field_ref = r.value();
    }
    return Result<GPT4oScores>::Ok(s);
}

// ---------------------------------------------------------------------------
// GPT-4o feedback extraction
// ---------------------------------------------------------------------------
Result<GPT4oFeedbackPayload>
APIResponseParser::extract_gpt4o_fields(const nlohmann::json& doc) const {
    if (!doc.is_object()) {
        return Result<GPT4oFeedbackPayload>::Err(
            Error{ErrorCode::SCHEMA_VIOLATION, "GPT-4o response is not a JSON object"});
    }

    GPT4oFeedbackPayload payload{};

    // scores (required)
    {
        auto r = parse_scores(doc);
        if (r.is_err()) return Result<GPT4oFeedbackPayload>::Err(r.error());
        payload.scores = r.value();
    }

    // transcript_corrected (required)
    {
        auto r = safe_get_bounded_string(doc, "transcript_corrected",
                                          GPT4oConstraints::MAX_TEXT_LEN);
        if (r.is_err()) return Result<GPT4oFeedbackPayload>::Err(r.error());
        payload.transcript_corrected = std::move(r.value());
    }

    // overall_summary (required)
    {
        auto r = safe_get_bounded_string(doc, "overall_summary",
                                          GPT4oConstraints::MAX_FIELD_LEN);
        if (r.is_err()) return Result<GPT4oFeedbackPayload>::Err(r.error());
        payload.overall_summary = std::move(r.value());
    }

    // mistakes array (optional — model may omit if no mistakes)
    if (auto r = safe_get_bounded_array(doc, "mistakes", GPT4oConstraints::MAX_MISTAKES);
        r.is_ok()) {
        for (const auto& m : *r.value()) {
            auto mr = parse_mistake(m);
            if (mr.is_err()) return Result<GPT4oFeedbackPayload>::Err(mr.error());
            payload.mistakes.push_back(std::move(mr.value()));
        }
    }

    // slang_alternatives array (optional)
    if (auto r = safe_get_bounded_array(doc, "slang_alternatives", GPT4oConstraints::MAX_SLANG);
        r.is_ok()) {
        for (const auto& s : *r.value()) {
            auto sr = parse_slang_alternative(s);
            if (sr.is_err()) return Result<GPT4oFeedbackPayload>::Err(sr.error());
            payload.slang_alternatives.push_back(std::move(sr.value()));
        }
    }

    // vocabulary_suggestions array (optional)
    if (auto r = safe_get_bounded_array(doc, "vocabulary_suggestions", GPT4oConstraints::MAX_VOCAB);
        r.is_ok()) {
        for (const auto& v : *r.value()) {
            auto vr = parse_vocab_suggestion(v);
            if (vr.is_err()) return Result<GPT4oFeedbackPayload>::Err(vr.error());
            payload.vocabulary_suggestions.push_back(std::move(vr.value()));
        }
    }

    // Optional text fields
    auto try_string = [&](std::string_view key, std::string& dest) {
        if (auto it = doc.find(std::string(key)); it != doc.end() && it->is_string()) {
            dest = it->get<std::string>().substr(0, GPT4oConstraints::MAX_FIELD_LEN);
        }
    };
    try_string("natural_version",     payload.natural_version);
    try_string("pronunciation_notes", payload.pronunciation_notes);
    try_string("fluency_notes",       payload.fluency_notes);
    try_string("model_used",          payload.model_used);

    return Result<GPT4oFeedbackPayload>::Ok(std::move(payload));
}

// ---------------------------------------------------------------------------
// Public parse methods
// ---------------------------------------------------------------------------
Result<WhisperTranscriptionResult>
APIResponseParser::parse_whisper_response(std::string_view json_text) const {
    return parse_json_safely(json_text)
        .and_then([this](const nlohmann::json& doc) {
            return extract_whisper_fields(doc);
        });
}

Result<GPT4oFeedbackPayload>
APIResponseParser::parse_gpt4o_feedback(std::string_view json_text) const {
    return parse_json_safely(json_text)
        .and_then([this](const nlohmann::json& doc) {
            return extract_gpt4o_fields(doc);
        });
}

Result<WhisperTranscriptionResult>
APIResponseParser::parse_whisper_partial(std::string_view incomplete_json) const {
    // Attempt normal parse first
    auto result = parse_json_safely(incomplete_json);
    if (result.is_err()) {
        // Check if the error is due to truncation (common: unterminated string/array)
        return Result<WhisperTranscriptionResult>::Err(
            Error{ErrorCode::PARTIAL_RESPONSE,
                  "Whisper response appears truncated",
                  result.error().message});
    }
    return extract_whisper_fields(result.value());
}

// ---------------------------------------------------------------------------
// Schema validation — enumerate all violations (for tests/triage)
// ---------------------------------------------------------------------------
std::vector<Error>
APIResponseParser::validate_whisper_schema(const nlohmann::json& doc) const {
    std::vector<Error> errors;

    auto check = [&](auto result) {
        if (result.is_err()) errors.push_back(result.error());
    };

    check(safe_get_bounded_string(doc, "text",     WhisperConstraints::MAX_TEXT_LENGTH));
    check(safe_get_bounded_double(doc, "duration",  WhisperConstraints::MIN_DURATION,
                                                     WhisperConstraints::MAX_DURATION));
    check(safe_get_bounded_string(doc, "language",  WhisperConstraints::MAX_LANGUAGE_LEN));
    check(safe_get_bounded_array(doc,  "segments",  WhisperConstraints::MAX_SEGMENTS));

    return errors;
}

std::vector<Error>
APIResponseParser::validate_gpt4o_schema(const nlohmann::json& doc) const {
    std::vector<Error> errors;
    auto check = [&](auto result) {
        if (result.is_err()) errors.push_back(result.error());
    };

    check(safe_get_bounded_string(doc, "transcript_corrected", GPT4oConstraints::MAX_TEXT_LEN));
    check(safe_get_bounded_string(doc, "overall_summary",      GPT4oConstraints::MAX_FIELD_LEN));

    // Check scores object
    auto scores_r = parse_scores(doc);
    if (scores_r.is_err()) errors.push_back(scores_r.error());

    return errors;
}

} // namespace hardening
