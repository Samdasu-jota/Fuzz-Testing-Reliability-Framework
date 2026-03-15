// fuzz_transcript_normalizer.cpp — libFuzzer target for TranscriptNormalizer
//
// Compiled with: -fsanitize=fuzzer,address,undefined
// Run with: cmake --build build/fuzzer --target run_fuzz_transcript_normalizer
//
// This fuzzer stress-tests the transcript cleaning pipeline that sits between
// Whisper output and the GPT-4o feedback prompt in the Python pipeline.
//
// Bug classes this fuzzer is designed to catch:
//   1. Null byte passthrough → null-terminated string truncation in GPT-4o API call
//   2. Control character injection → corrupts structured JSON prompt template
//   3. Prompt injection via encoded patterns → bypasses case-insensitive check
//   4. UTF-8 expansion attacks → adversarial input expands past token limit
//   5. Infinite loop in filler word removal → crafted overlapping patterns
//   6. Output longer than input (normalization MUST be non-expanding)
//
// Invariants enforced by assertions (detected as crashes by libFuzzer+ASan):
//   I1: normalize() must never crash on any input
//   I2: If Ok, output is always valid UTF-8
//   I3: If remove_null_bytes=true, output has no null bytes
//   I4: output.size() <= input.size() * 4 + 10 (expansion bound)
//   I5: detect_prompt_injection() is idempotent (same answer twice)
//   I6: Two calls to normalize() with same config produce identical results
//
// Seed corpus: corpus/transcript_normalizer/seeds/

#include "hardening/transcript_normalizer.hpp"
#include <fuzzer/FuzzedDataProvider.h>
#include <cassert>
#include <cstdint>
#include <span>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0) return 0;

    FuzzedDataProvider fdp(data, size);

    // ---------------------------------------------------------------------------
    // Extract NormalizationConfig from first byte (bitmask)
    // This is the key design choice: by deriving config from input data,
    // libFuzzer explores all combinations of normalization features automatically.
    // Each bit controls one feature flag.
    // ---------------------------------------------------------------------------
    const uint8_t config_flags = fdp.ConsumeIntegral<uint8_t>();

    hardening::NormalizationConfig config;
    config.strip_control_chars    = (config_flags & 0x01) != 0;
    config.normalize_unicode      = (config_flags & 0x02) != 0;
    config.remove_null_bytes      = (config_flags & 0x04) != 0;
    config.enforce_utf8_validity  = (config_flags & 0x08) != 0;
    config.remove_filler_words    = (config_flags & 0x10) != 0;
    config.collapse_whitespace    = (config_flags & 0x20) != 0;
    config.check_prompt_injection = (config_flags & 0x40) != 0;

    // Fuzz max_input_length: small values test the length guard code path,
    // large values let the fuzzer explore deeper processing logic.
    config.max_input_length  = fdp.ConsumeIntegralInRange<size_t>(0, 100000);
    config.max_output_length = config.max_input_length; // Keep consistent

    // The remaining bytes are the "transcript" — completely unconstrained.
    // libFuzzer will generate: null bytes, invalid UTF-8, control chars,
    // injection patterns, and eventually real English text.
    const std::string input_text = fdp.ConsumeRemainingBytesAsString();

    hardening::TranscriptNormalizer normalizer(config);

    // ---------------------------------------------------------------------------
    // Invariant I1: normalize() must never crash (no SIGSEGV/abort/throw)
    // ---------------------------------------------------------------------------
    auto result = normalizer.normalize(input_text);

    if (result.is_ok()) {
        const auto& norm = result.value();
        const std::string& out = norm.normalized_text;

        // Invariant I2: output is always valid UTF-8 if enforce_utf8_validity was on
        if (config.enforce_utf8_validity) {
            const auto* bytes = reinterpret_cast<const uint8_t*>(out.data());
            const bool valid = normalizer.is_valid_utf8(
                std::span<const uint8_t>(bytes, out.size()));
            assert(valid && "I2 violation: normalize() returned invalid UTF-8");
        }

        // Invariant I3: no null bytes in output if remove_null_bytes was on
        if (config.remove_null_bytes) {
            assert(!normalizer.detect_null_byte(out) &&
                   "I3 violation: null byte survived remove_null_bytes=true");
        }

        // Invariant I4: output is not explosively larger than input.
        // UTF-8 replacement: each bad byte becomes 3 bytes (U+FFFD = EF BF BD),
        // so worst case is 3x expansion. We allow 4x + 10 for safety.
        // If this triggers, we have a normalization expansion bug.
        const size_t max_expected = input_text.size() * 4 + 10;
        assert(out.size() <= max_expected &&
               "I4 violation: output larger than 4x input — possible expansion bug");

        // Invariant I5: detect_prompt_injection() is idempotent
        const bool check1 = normalizer.detect_prompt_injection(out);
        const bool check2 = normalizer.detect_prompt_injection(out);
        assert(check1 == check2 &&
               "I5 violation: detect_prompt_injection() is non-deterministic");

        // Invariant I6: normalize() is deterministic — same input, same config,
        // same output. Run it twice and compare.
        hardening::TranscriptNormalizer normalizer2(config);
        auto result2 = normalizer2.normalize(input_text);
        assert(result2.is_ok() &&
               "I6 violation: second normalize() call returned different Ok/Err");
        if (result2.is_ok()) {
            assert(result2.value().normalized_text == out &&
                   "I6 violation: normalize() is non-deterministic (different outputs)");
        }
    } else {
        // Err is valid — means input was correctly rejected (too long, injection, etc.)
        // But: even on Err, the individual steps should not crash when called directly.
        (void)normalizer.validate_and_fix_utf8(input_text);
        (void)normalizer.detect_null_byte(input_text);
        (void)normalizer.detect_prompt_injection(input_text);

        // Err with EXCESSIVE_LENGTH is expected when max_input_length is small
        // Err with PROMPT_INJECTION_DETECTED is expected for injection patterns
        // Err with NULL_BYTE_INJECTION means null bytes were found with removal disabled
    }

    return 0;
}
