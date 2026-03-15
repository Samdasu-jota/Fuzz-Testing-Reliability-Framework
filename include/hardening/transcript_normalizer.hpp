#pragma once

// transcript_normalizer.hpp — UTF-8 safety and security hardening for transcripts.
//
// This component mirrors the Python pipeline's transcription.py stage, which:
//   1. Strips filler words from Whisper output (um, uh, like, you know...)
//   2. Passes cleaned_text to the GPT-4o feedback prompt
//
// The Python code has NO defenses against:
//   - Null bytes in the transcript (silently truncate strings in some contexts)
//   - Control characters injected into GPT-4o prompts
//   - Invalid UTF-8 sequences that Python may handle differently than the DB
//   - Prompt injection attacks via the transcript text itself
//   - Adversarial Unicode that expands past max token limits
//
// This C++ normalizer is the hardening layer AND the fuzz target:
//   - fuzz_transcript_normalizer feeds arbitrary byte sequences as transcripts
//   - Each invariant assertion catches a class of bug without a crash
//   - Bugs found here map to fixes needed in transcription.py and feedback_service.py

#include "result.hpp"
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace hardening {

// ---------------------------------------------------------------------------
// Normalization configuration — each option is independently testable
// ---------------------------------------------------------------------------
struct NormalizationConfig {
    bool   strip_control_chars    = true;  // Remove ASCII control chars (0x00-0x1F, 0x7F)
    bool   normalize_unicode      = true;  // NFC normalization (compose canonical forms)
    bool   remove_null_bytes      = true;  // Explicit null byte removal (defense-in-depth)
    bool   enforce_utf8_validity  = true;  // Replace invalid UTF-8 sequences with U+FFFD
    bool   remove_filler_words    = true;  // Strip English filler words (matches Python)
    bool   collapse_whitespace    = true;  // Normalize runs of whitespace to single space
    bool   check_prompt_injection = true;  // Detect prompt injection patterns

    // Matches Python pipeline's MAX_AUDIO_DURATION_SECONDS * avg_words_per_second
    // ~300 seconds * 150 wpm * avg 5 chars/word = 225,000 chars
    size_t max_input_length  = 50000;
    size_t max_output_length = 50000;
};

// ---------------------------------------------------------------------------
// Result type from normalization
// ---------------------------------------------------------------------------
struct NormalizationResult {
    std::string normalized_text;
    size_t      original_length{0};
    size_t      chars_removed{0};
    size_t      control_chars_found{0};
    size_t      invalid_utf8_sequences_replaced{0};
    bool        prompt_injection_detected{false};
    std::vector<std::string> filler_words_removed;
};

// ---------------------------------------------------------------------------
// TranscriptNormalizer
// ---------------------------------------------------------------------------
class TranscriptNormalizer {
public:
    // English filler words matching Python's transcription.py remove_filler_words()
    // List must be kept in sync with the Python implementation.
    static const std::vector<std::string_view> ENGLISH_FILLER_WORDS;

    // Prompt injection patterns — strings that, if present in transcript,
    // could hijack the GPT-4o system prompt in feedback_service.py.
    // Pattern matching is case-insensitive.
    static const std::vector<std::string_view> INJECTION_PATTERNS;

    explicit TranscriptNormalizer(NormalizationConfig config = {});

    // ---------------------------------------------------------------------------
    // Primary entry point — runs all enabled normalization steps in order:
    //   1. Length check
    //   2. UTF-8 validation and replacement
    //   3. Null byte removal
    //   4. Control character stripping
    //   5. Prompt injection detection (does not remove — only flags)
    //   6. Unicode NFC normalization
    //   7. Filler word removal
    //   8. Whitespace collapsing
    // ---------------------------------------------------------------------------
    [[nodiscard]] Result<NormalizationResult> normalize(std::string_view input) const;

    // ---------------------------------------------------------------------------
    // Individual normalization steps — composable, exposed for targeted fuzzing
    // and unit testing of individual components.
    // ---------------------------------------------------------------------------

    // UTF-8 validation: replaces invalid byte sequences with U+FFFD (EF BF BD)
    // Never truncates — always returns a valid UTF-8 string the same length or longer.
    [[nodiscard]] Result<std::string> validate_and_fix_utf8(std::string_view input) const;

    // Null byte removal: removes 0x00 bytes
    [[nodiscard]] Result<std::string> remove_null_bytes(std::string_view input) const;

    // Control character stripping: removes 0x01–0x1F (excluding 0x09 tab, 0x0A LF, 0x0D CR)
    // and 0x7F DEL. Keeps tab/newline for text that may have paragraph structure.
    [[nodiscard]] Result<std::string> strip_control_chars(std::string_view input) const;

    // Filler word removal: case-insensitive, word-boundary-aware
    // Matches the Python pipeline's exact filler word list.
    [[nodiscard]] Result<std::string> remove_fillers(std::string_view input) const;

    // Whitespace normalization: collapse multiple spaces/tabs/newlines to single space,
    // trim leading/trailing whitespace.
    [[nodiscard]] Result<std::string> collapse_whitespace(std::string_view input) const;

    // ---------------------------------------------------------------------------
    // Security detection — pure bool predicates, never modify input
    // ---------------------------------------------------------------------------

    // Detect prompt injection: looks for patterns that could override system prompt
    // or instruct the model to ignore previous instructions.
    [[nodiscard]] bool detect_prompt_injection(std::string_view text) const noexcept;

    // Null byte detection: fast scan for 0x00 bytes
    [[nodiscard]] bool detect_null_byte(std::string_view text) const noexcept;

    // UTF-8 validity check (no replacement — pure predicate)
    [[nodiscard]] bool is_valid_utf8(std::span<const uint8_t> bytes) const noexcept;

    // Find byte offsets of invalid UTF-8 sequences (for detailed error reporting)
    [[nodiscard]] std::vector<size_t>
    find_invalid_utf8_offsets(std::string_view input) const;

    const NormalizationConfig& config() const noexcept { return config_; }

private:
    NormalizationConfig config_;

    // UTF-8 state machine: decode one codepoint from input at offset.
    // Returns (codepoint, bytes_consumed) or Err on invalid sequence.
    struct UTF8DecodeResult {
        uint32_t codepoint;
        size_t   bytes_consumed;
    };
    [[nodiscard]] Result<UTF8DecodeResult>
    decode_utf8_char(std::string_view input, size_t offset) const;

    // Check if a Unicode codepoint is a control character that should be stripped.
    [[nodiscard]] static bool is_strip_control(uint32_t cp) noexcept;

    // Check if a Unicode codepoint is in the "dangerous" range for LLM prompts.
    // This includes: directional overrides, zero-width joiners, homoglyph-adjacent chars.
    [[nodiscard]] static bool is_prompt_dangerous_codepoint(uint32_t cp) noexcept;

    // Check if `text` contains `pattern` as a word (not substring of a larger word).
    // Case-insensitive. Returns position or std::string::npos.
    [[nodiscard]] static size_t
    find_word(std::string_view text, std::string_view word) noexcept;
};

} // namespace hardening
