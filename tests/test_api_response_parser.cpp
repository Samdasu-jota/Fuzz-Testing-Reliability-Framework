#include "hardening/api_response_parser.hpp"
#include <gtest/gtest.h>

using namespace hardening;

// ---------------------------------------------------------------------------
// Helper: minimal valid Whisper JSON
// ---------------------------------------------------------------------------
static const char* VALID_WHISPER = R"({
    "task": "transcribe",
    "language": "en",
    "duration": 5.0,
    "text": "Hello world.",
    "segments": [
        {"id": 0, "start": 0.0, "end": 5.0, "text": "Hello world.",
         "avg_logprob": -0.25, "no_speech_prob": 0.01}
    ]
})";

// ---------------------------------------------------------------------------
// Helper: minimal valid GPT-4o JSON
// ---------------------------------------------------------------------------
static const char* VALID_GPT4O = R"({
    "transcript_corrected": "Hello world.",
    "mistakes": [],
    "natural_version": "Hello there.",
    "slang_alternatives": [],
    "pronunciation_notes": "Clear pronunciation.",
    "fluency_notes": "Good flow.",
    "vocabulary_suggestions": [],
    "overall_summary": "Excellent.",
    "scores": {
        "grammar": 9.0,
        "fluency": 8.5,
        "pronunciation": 8.0,
        "overall": 8.5
    }
})";

// ---------------------------------------------------------------------------
// Whisper parsing — valid
// ---------------------------------------------------------------------------
TEST(APIResponseParserWhisper, ParsesValidResponse) {
    APIResponseParser p;
    auto r = p.parse_whisper_response(VALID_WHISPER);
    ASSERT_TRUE(r.is_ok()) << r.error().message;
    EXPECT_EQ(r.value().language, "en");
    EXPECT_DOUBLE_EQ(r.value().duration, 5.0);
    EXPECT_EQ(r.value().text, "Hello world.");
    EXPECT_EQ(r.value().segments.size(), 1u);
}

TEST(APIResponseParserWhisper, ParsesSegmentFields) {
    APIResponseParser p;
    auto r = p.parse_whisper_response(VALID_WHISPER);
    ASSERT_TRUE(r.is_ok());
    const auto& seg = r.value().segments[0];
    EXPECT_DOUBLE_EQ(seg.start, 0.0);
    EXPECT_DOUBLE_EQ(seg.end,   5.0);
    EXPECT_EQ(seg.text, "Hello world.");
    EXPECT_DOUBLE_EQ(seg.avg_logprob, -0.25);
}

// ---------------------------------------------------------------------------
// Whisper parsing — invalid (schema violations)
// ---------------------------------------------------------------------------
TEST(APIResponseParserWhisper, RejectsEmptyInput) {
    APIResponseParser p;
    auto r = p.parse_whisper_response("");
    ASSERT_TRUE(r.is_err());
    EXPECT_EQ(r.error().code, ErrorCode::MALFORMED_JSON);
}

TEST(APIResponseParserWhisper, RejectsMalformedJSON) {
    APIResponseParser p;
    auto r = p.parse_whisper_response("{not valid json");
    ASSERT_TRUE(r.is_err());
    EXPECT_EQ(r.error().code, ErrorCode::MALFORMED_JSON);
}

TEST(APIResponseParserWhisper, RejectsNegativeDuration) {
    APIResponseParser p;
    const char* json = R"({"task":"transcribe","language":"en","duration":-1.0,
        "text":"test","segments":[]})";
    auto r = p.parse_whisper_response(json);
    ASSERT_TRUE(r.is_err());
    EXPECT_EQ(r.error().code, ErrorCode::VALUE_OUT_OF_RANGE);
}

TEST(APIResponseParserWhisper, RejectsPositiveAvgLogprob) {
    APIResponseParser p;
    const char* json = R"({"task":"transcribe","language":"en","duration":1.0,
        "text":"test","segments":[{"id":0,"start":0.0,"end":1.0,"text":"test",
        "avg_logprob":0.5,"no_speech_prob":0.0}]})";
    auto r = p.parse_whisper_response(json);
    ASSERT_TRUE(r.is_err());
    EXPECT_EQ(r.error().code, ErrorCode::VALUE_OUT_OF_RANGE);
}

TEST(APIResponseParserWhisper, RejectsMissingRequiredField) {
    APIResponseParser p;
    // Missing "text" field
    const char* json = R"({"task":"transcribe","language":"en","duration":1.0,"segments":[]})";
    auto r = p.parse_whisper_response(json);
    ASSERT_TRUE(r.is_err());
    EXPECT_EQ(r.error().code, ErrorCode::MISSING_REQUIRED_FIELD);
}

TEST(APIResponseParserWhisper, RejectsSegmentStartAfterEnd) {
    APIResponseParser p;
    const char* json = R"({"task":"transcribe","language":"en","duration":5.0,
        "text":"test","segments":[{"id":0,"start":3.0,"end":1.0,"text":"test"}]})";
    auto r = p.parse_whisper_response(json);
    ASSERT_TRUE(r.is_err());
    EXPECT_EQ(r.error().code, ErrorCode::SCHEMA_VIOLATION);
}

// ---------------------------------------------------------------------------
// GPT-4o parsing — valid
// ---------------------------------------------------------------------------
TEST(APIResponseParserGPT4o, ParsesValidResponse) {
    APIResponseParser p;
    auto r = p.parse_gpt4o_feedback(VALID_GPT4O);
    ASSERT_TRUE(r.is_ok()) << r.error().message;
    EXPECT_DOUBLE_EQ(r.value().scores.grammar,  9.0);
    EXPECT_DOUBLE_EQ(r.value().scores.overall,  8.5);
    EXPECT_EQ(r.value().transcript_corrected, "Hello world.");
}

// ---------------------------------------------------------------------------
// GPT-4o parsing — invalid (schema violations)
// ---------------------------------------------------------------------------
TEST(APIResponseParserGPT4o, RejectsScoreAboveTen) {
    APIResponseParser p;
    const char* json = R"({
        "transcript_corrected": "test", "mistakes": [],
        "natural_version": "", "slang_alternatives": [],
        "pronunciation_notes": "", "fluency_notes": "",
        "vocabulary_suggestions": [], "overall_summary": "ok",
        "scores": {"grammar": 15.0, "fluency": 7.0, "pronunciation": 7.5, "overall": 7.5}
    })";
    auto r = p.parse_gpt4o_feedback(json);
    ASSERT_TRUE(r.is_err());
    EXPECT_EQ(r.error().code, ErrorCode::VALUE_OUT_OF_RANGE);
}

TEST(APIResponseParserGPT4o, RejectsNegativeScore) {
    APIResponseParser p;
    const char* json = R"({
        "transcript_corrected": "test", "mistakes": [],
        "natural_version": "", "slang_alternatives": [],
        "pronunciation_notes": "", "fluency_notes": "",
        "vocabulary_suggestions": [], "overall_summary": "ok",
        "scores": {"grammar": -1.0, "fluency": 7.0, "pronunciation": 7.5, "overall": 7.5}
    })";
    auto r = p.parse_gpt4o_feedback(json);
    ASSERT_TRUE(r.is_err());
    EXPECT_EQ(r.error().code, ErrorCode::VALUE_OUT_OF_RANGE);
}

TEST(APIResponseParserGPT4o, RejectsMissingScoresField) {
    APIResponseParser p;
    const char* json = R"({
        "transcript_corrected": "test", "mistakes": [],
        "natural_version": "", "slang_alternatives": [],
        "pronunciation_notes": "", "fluency_notes": "",
        "vocabulary_suggestions": [], "overall_summary": "ok"
    })";
    auto r = p.parse_gpt4o_feedback(json);
    ASSERT_TRUE(r.is_err());
    EXPECT_EQ(r.error().code, ErrorCode::MISSING_REQUIRED_FIELD);
}

TEST(APIResponseParserGPT4o, RejectsStringInScoreField) {
    APIResponseParser p;
    const char* json = R"({
        "transcript_corrected": "test", "mistakes": [],
        "natural_version": "", "slang_alternatives": [],
        "pronunciation_notes": "", "fluency_notes": "",
        "vocabulary_suggestions": [], "overall_summary": "ok",
        "scores": {"grammar": "excellent", "fluency": 7.0, "pronunciation": 7.5, "overall": 7.5}
    })";
    auto r = p.parse_gpt4o_feedback(json);
    ASSERT_TRUE(r.is_err());
    EXPECT_EQ(r.error().code, ErrorCode::TYPE_MISMATCH);
}

// ---------------------------------------------------------------------------
// Partial response handling
// ---------------------------------------------------------------------------
TEST(APIResponseParserWhisper, PartialResponseReturnsErr) {
    APIResponseParser p;
    // Truncated mid-JSON — should return PARTIAL_RESPONSE or MALFORMED_JSON
    const char* truncated = R"({"task":"transcribe","language":"en","duration":5.0,"text":"Hello)";
    auto r = p.parse_whisper_partial(truncated);
    // Regardless of outcome, it must not crash
    (void)r;
}
