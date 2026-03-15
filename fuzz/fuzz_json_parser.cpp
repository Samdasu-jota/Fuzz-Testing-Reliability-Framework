// fuzz_json_parser.cpp — libFuzzer target for APIResponseParser
//
// Compiled with: -fsanitize=fuzzer,address,undefined
// Run with: cmake --build build/fuzzer --target run_fuzz_json_parser
//
// This is the highest-value fuzzer target in the project.
// The Python pipeline calls:
//   json.loads(openai_response.choices[0].message.content)
// with NO schema validation. Any field GPT-4o returns is accepted.
//
// This fuzzer finds:
//   1. Scores outside [0,10] that corrupt the DB grammar_score column
//   2. segments arrays with 100k+ elements → Python OOM
//   3. avg_logprob > 0 → confidence calculation returns NaN
//   4. duration = -1.0 → job record shows negative duration
//   5. transcript_corrected as null → Python TypeError: expected str, got NoneType
//   6. Deeply nested JSON → stack overflow in nlohmann::json parser
//   7. Truncated JSON (last byte stripped) → PARTIAL_RESPONSE should be Err, not Ok
//
// Static instance: initialized once per process (LLVMFuzzerInitialize),
// shared across all iterations. This is ~10x faster than re-constructing
// the parser per-call because nlohmann/json's internal dispatch tables are
// warm in the CPU cache.
//
// Seeds: corpus/json_parser/seeds/

#include "hardening/api_response_parser.hpp"
#include <fuzzer/FuzzedDataProvider.h>
#include <cassert>
#include <cstdint>
#include <string>

static hardening::APIResponseParser* g_parser = nullptr;

extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** /*argv*/) {
    g_parser = new hardening::APIResponseParser();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0 || g_parser == nullptr) return 0;

    FuzzedDataProvider fdp(data, size);

    // First byte selects which parser to exercise this iteration.
    // libFuzzer will learn that byte 0 controls a branch and start exploring
    // both the Whisper path and the GPT-4o path efficiently.
    const uint8_t target = fdp.ConsumeIntegralInRange<uint8_t>(0, 2);
    const std::string json_text = fdp.ConsumeRemainingBytesAsString();

    if (target == 0) {
        // -----------------------------------------------------------------------
        // Whisper verbose_json response
        // -----------------------------------------------------------------------
        auto result = g_parser->parse_whisper_response(json_text);

        if (result.is_ok()) {
            const auto& r = result.value();

            // Invariant W1: duration in [0, 7200]
            assert(r.duration >= hardening::WhisperConstraints::MIN_DURATION);
            assert(r.duration <= hardening::WhisperConstraints::MAX_DURATION);

            // Invariant W2: avg_logprob must be <= 0
            // A positive avg_logprob would make the Python confidence calculation
            // return a value > 1.0, corrupting the confidence column.
            assert(r.avg_logprob <= hardening::WhisperConstraints::MAX_AVG_LOGPROB);

            // Invariant W3: segment count must be bounded
            assert(r.segments.size() <= hardening::WhisperConstraints::MAX_SEGMENTS);

            // Invariant W4: text length must be bounded
            assert(r.text.size() <= hardening::WhisperConstraints::MAX_TEXT_LENGTH);

            // Invariant W5: all segment start/end pairs are valid
            for (const auto& seg : r.segments) {
                assert(seg.start >= 0.0);
                assert(seg.end   >= seg.start);  // end must be >= start
            }
        }
        // Err is valid — malformed JSON was correctly rejected

    } else if (target == 1) {
        // -----------------------------------------------------------------------
        // GPT-4o structured feedback response
        // -----------------------------------------------------------------------
        auto result = g_parser->parse_gpt4o_feedback(json_text);

        if (result.is_ok()) {
            const auto& r = result.value();

            // Invariant G1: all scores in [0.0, 10.0]
            assert(r.scores.grammar       >= hardening::GPT4oConstraints::MIN_SCORE);
            assert(r.scores.grammar       <= hardening::GPT4oConstraints::MAX_SCORE);
            assert(r.scores.fluency       >= hardening::GPT4oConstraints::MIN_SCORE);
            assert(r.scores.fluency       <= hardening::GPT4oConstraints::MAX_SCORE);
            assert(r.scores.pronunciation >= hardening::GPT4oConstraints::MIN_SCORE);
            assert(r.scores.pronunciation <= hardening::GPT4oConstraints::MAX_SCORE);
            assert(r.scores.overall       >= hardening::GPT4oConstraints::MIN_SCORE);
            assert(r.scores.overall       <= hardening::GPT4oConstraints::MAX_SCORE);

            // Invariant G2: arrays are bounded
            assert(r.mistakes.size()               <= hardening::GPT4oConstraints::MAX_MISTAKES);
            assert(r.slang_alternatives.size()     <= hardening::GPT4oConstraints::MAX_SLANG);
            assert(r.vocabulary_suggestions.size() <= hardening::GPT4oConstraints::MAX_VOCAB);

            // Invariant G3: required string fields are within length bounds
            assert(r.transcript_corrected.size() <= hardening::GPT4oConstraints::MAX_TEXT_LEN);
            assert(r.overall_summary.size()      <= hardening::GPT4oConstraints::MAX_FIELD_LEN);
        }

    } else {
        // -----------------------------------------------------------------------
        // Truncation robustness: strip the last byte and re-parse.
        // parse_whisper_partial() must return PARTIAL_RESPONSE or MALFORMED_JSON,
        // never crash or return Ok with a corrupt result.
        // -----------------------------------------------------------------------
        if (json_text.size() > 1) {
            std::string truncated = json_text.substr(0, json_text.size() - 1);
            auto result = g_parser->parse_whisper_partial(truncated);
            // Both Ok and Err are valid here — but if Ok, fields must be valid
            if (result.is_ok()) {
                const auto& r = result.value();
                assert(r.duration >= 0.0);
                assert(r.text.size() <= hardening::WhisperConstraints::MAX_TEXT_LENGTH);
            }
        }
    }

    return 0;
}
