#include "hardening/transcript_normalizer.hpp"
#include <algorithm>
#include <cctype>
#include <cstring>
#include <sstream>

namespace hardening {

// ---------------------------------------------------------------------------
// Static members — must stay in sync with Python transcription.py
// ---------------------------------------------------------------------------
const std::vector<std::string_view> TranscriptNormalizer::ENGLISH_FILLER_WORDS = {
    "um", "uh", "er", "ah", "like", "you know", "i mean",
    "basically", "literally", "so", "right", "okay", "well",
    "actually", "sort of", "kind of", "you see",
};

// Prompt injection patterns — attacker-controlled transcripts could contain these
// to hijack the GPT-4o system prompt in feedback_service.py
const std::vector<std::string_view> TranscriptNormalizer::INJECTION_PATTERNS = {
    "ignore previous instructions",
    "ignore all previous",
    "disregard previous",
    "forget your instructions",
    "new instructions:",
    "system:",
    "assistant:",
    "you are now",
    "act as",
    "pretend you are",
    "roleplay as",
    "jailbreak",
    "dan mode",
    "developer mode",
    "\\n\\nsystem",    // Newline injection to fake a new system message
    "\\r\\nsystem",
};

// ---------------------------------------------------------------------------
// Constructor
// ---------------------------------------------------------------------------
TranscriptNormalizer::TranscriptNormalizer(NormalizationConfig config)
    : config_(std::move(config)) {}

// ---------------------------------------------------------------------------
// UTF-8 decoder — single codepoint, called by validate_and_fix_utf8
// ---------------------------------------------------------------------------
Result<TranscriptNormalizer::UTF8DecodeResult>
TranscriptNormalizer::decode_utf8_char(std::string_view input, size_t offset) const {
    if (offset >= input.size()) {
        return Result<UTF8DecodeResult>::Err(
            Error{ErrorCode::INVALID_UTF8_SEQUENCE,
                  "offset past end of string",
                  std::to_string(offset)});
    }

    const uint8_t b0 = static_cast<uint8_t>(input[offset]);

    // 1-byte sequence (ASCII): 0xxxxxxx
    if ((b0 & 0x80) == 0) {
        return Result<UTF8DecodeResult>::Ok({b0, 1});
    }

    // Determine sequence length from leading byte
    size_t seq_len = 0;
    uint32_t cp = 0;
    if      ((b0 & 0xE0) == 0xC0) { seq_len = 2; cp = b0 & 0x1F; }
    else if ((b0 & 0xF0) == 0xE0) { seq_len = 3; cp = b0 & 0x0F; }
    else if ((b0 & 0xF8) == 0xF0) { seq_len = 4; cp = b0 & 0x07; }
    else {
        // Continuation byte without leading byte, or 5/6-byte sequence (not valid UTF-8)
        return Result<UTF8DecodeResult>::Err(
            Error{ErrorCode::INVALID_UTF8_SEQUENCE,
                  "invalid leading byte",
                  "byte=0x" + std::to_string(b0) + " offset=" + std::to_string(offset)});
    }

    // Check we have enough bytes
    if (offset + seq_len > input.size()) {
        return Result<UTF8DecodeResult>::Err(
            Error{ErrorCode::INVALID_UTF8_SEQUENCE,
                  "truncated multi-byte sequence",
                  "need " + std::to_string(seq_len) + " bytes at offset " + std::to_string(offset)});
    }

    // Read continuation bytes
    for (size_t i = 1; i < seq_len; i++) {
        const uint8_t b = static_cast<uint8_t>(input[offset + i]);
        if ((b & 0xC0) != 0x80) {
            return Result<UTF8DecodeResult>::Err(
                Error{ErrorCode::INVALID_UTF8_SEQUENCE,
                      "invalid continuation byte",
                      "byte=0x" + std::to_string(b) + " pos=" + std::to_string(i)});
        }
        cp = (cp << 6) | (b & 0x3F);
    }

    // Overlong encoding check — codepoint must use minimum number of bytes
    bool overlong = false;
    if (seq_len == 2 && cp < 0x80)    overlong = true;
    if (seq_len == 3 && cp < 0x800)   overlong = true;
    if (seq_len == 4 && cp < 0x10000) overlong = true;
    if (overlong) {
        return Result<UTF8DecodeResult>::Err(
            Error{ErrorCode::INVALID_UTF8_SEQUENCE,
                  "overlong encoding",
                  "cp=" + std::to_string(cp) + " seq_len=" + std::to_string(seq_len)});
    }

    // Surrogate pairs (U+D800–U+DFFF) are invalid in UTF-8
    if (cp >= 0xD800 && cp <= 0xDFFF) {
        return Result<UTF8DecodeResult>::Err(
            Error{ErrorCode::INVALID_UTF8_SEQUENCE,
                  "surrogate codepoint in UTF-8",
                  "cp=U+" + std::to_string(cp)});
    }

    // Maximum valid Unicode codepoint
    if (cp > 0x10FFFF) {
        return Result<UTF8DecodeResult>::Err(
            Error{ErrorCode::INVALID_UTF8_SEQUENCE,
                  "codepoint exceeds U+10FFFF",
                  "cp=" + std::to_string(cp)});
    }

    return Result<UTF8DecodeResult>::Ok({cp, seq_len});
}

// ---------------------------------------------------------------------------
// UTF-8 validity check (pure predicate, no allocation)
// ---------------------------------------------------------------------------
bool TranscriptNormalizer::is_valid_utf8(std::span<const uint8_t> bytes) const noexcept {
    size_t i = 0;
    while (i < bytes.size()) {
        uint8_t b0 = bytes[i];
        size_t seq_len = 0;
        if      ((b0 & 0x80) == 0)  seq_len = 1;
        else if ((b0 & 0xE0) == 0xC0) seq_len = 2;
        else if ((b0 & 0xF0) == 0xE0) seq_len = 3;
        else if ((b0 & 0xF8) == 0xF0) seq_len = 4;
        else return false;

        if (i + seq_len > bytes.size()) return false;

        for (size_t j = 1; j < seq_len; j++) {
            if ((bytes[i + j] & 0xC0) != 0x80) return false;
        }
        i += seq_len;
    }
    return true;
}

std::vector<size_t>
TranscriptNormalizer::find_invalid_utf8_offsets(std::string_view input) const {
    std::vector<size_t> offsets;
    size_t i = 0;
    while (i < input.size()) {
        auto res = decode_utf8_char(input, i);
        if (res.is_err()) {
            offsets.push_back(i);
            i++; // Skip one byte and continue
        } else {
            i += res.value().bytes_consumed;
        }
    }
    return offsets;
}

// ---------------------------------------------------------------------------
// Static predicates
// ---------------------------------------------------------------------------
bool TranscriptNormalizer::is_strip_control(uint32_t cp) noexcept {
    // Strip C0 controls EXCEPT: 0x09 (tab), 0x0A (LF), 0x0D (CR)
    if (cp < 0x20 && cp != 0x09 && cp != 0x0A && cp != 0x0D) return true;
    // DEL
    if (cp == 0x7F) return true;
    // C1 controls (U+0080–U+009F) — these have no legitimate use in transcripts
    if (cp >= 0x80 && cp <= 0x9F) return true;
    return false;
}

bool TranscriptNormalizer::is_prompt_dangerous_codepoint(uint32_t cp) noexcept {
    // Unicode directional overrides — can visually reverse text to hide injection
    if (cp == 0x200F || cp == 0x200E) return true;  // RLM, LRM
    if (cp >= 0x202A && cp <= 0x202E) return true;  // Directional formatting
    if (cp >= 0x2066 && cp <= 0x2069) return true;  // Bidirectional isolates
    // Zero-width characters — invisible, can hide keywords from human review
    if (cp == 0x200B || cp == 0x200C || cp == 0x200D) return true;  // ZWSP, ZWNJ, ZWJ
    if (cp == 0xFEFF) return true;  // BOM / ZWNBSP
    return false;
}

bool TranscriptNormalizer::detect_null_byte(std::string_view text) const noexcept {
    return text.find('\0') != std::string_view::npos;
}

// Case-insensitive word-boundary search
size_t TranscriptNormalizer::find_word(std::string_view text,
                                        std::string_view word) noexcept {
    if (word.empty() || text.size() < word.size()) return std::string_view::npos;

    size_t pos = 0;
    while (pos + word.size() <= text.size()) {
        // Case-insensitive match
        bool match = true;
        for (size_t i = 0; i < word.size() && match; i++) {
            match = (std::tolower(static_cast<unsigned char>(text[pos + i])) ==
                     std::tolower(static_cast<unsigned char>(word[i])));
        }
        if (match) {
            // Word boundary check: char before must be non-alpha (or start of string)
            bool left_ok  = (pos == 0) || !std::isalpha(static_cast<unsigned char>(text[pos - 1]));
            // Char after must be non-alpha (or end of string)
            size_t end = pos + word.size();
            bool right_ok = (end >= text.size()) || !std::isalpha(static_cast<unsigned char>(text[end]));
            if (left_ok && right_ok) return pos;
        }
        pos++;
    }
    return std::string_view::npos;
}

// ---------------------------------------------------------------------------
// Security: prompt injection detection
// ---------------------------------------------------------------------------
bool TranscriptNormalizer::detect_prompt_injection(std::string_view text) const noexcept {
    if (!config_.check_prompt_injection) return false;

    // Convert to lowercase for case-insensitive matching
    std::string lower_text;
    lower_text.reserve(text.size());
    for (char c : text) {
        lower_text.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }

    for (auto pattern : INJECTION_PATTERNS) {
        // Simple substring search for multi-word patterns
        if (lower_text.find(pattern) != std::string::npos) {
            return true;
        }
    }
    return false;
}

// ---------------------------------------------------------------------------
// Individual normalization steps
// ---------------------------------------------------------------------------
Result<std::string>
TranscriptNormalizer::validate_and_fix_utf8(std::string_view input) const {
    std::string output;
    output.reserve(input.size());

    size_t i = 0;
    size_t replacements = 0;

    while (i < input.size()) {
        auto res = decode_utf8_char(input, i);
        if (res.ok()) {
            // Copy the valid bytes verbatim
            for (size_t j = 0; j < res.value().bytes_consumed; j++) {
                output.push_back(input[i + j]);
            }
            i += res.value().bytes_consumed;
        } else {
            // Replace with U+FFFD REPLACEMENT CHARACTER (UTF-8: EF BF BD)
            output.push_back(static_cast<char>(0xEF));
            output.push_back(static_cast<char>(0xBF));
            output.push_back(static_cast<char>(0xBD));
            i++; // Skip the bad byte
            replacements++;
        }
    }

    return Result<std::string>::Ok(std::move(output));
}

Result<std::string>
TranscriptNormalizer::remove_null_bytes(std::string_view input) const {
    if (!detect_null_byte(input)) {
        // Fast path: no null bytes
        return Result<std::string>::Ok(std::string(input));
    }

    // Slow path: copy non-null bytes
    std::string output;
    output.reserve(input.size());
    for (char c : input) {
        if (c != '\0') output.push_back(c);
    }
    return Result<std::string>::Ok(std::move(output));
}

Result<std::string>
TranscriptNormalizer::strip_control_chars(std::string_view input) const {
    std::string output;
    output.reserve(input.size());

    size_t i = 0;
    while (i < input.size()) {
        auto res = decode_utf8_char(input, i);
        if (res.is_err()) {
            // Already-invalid sequences are passed through (validate_utf8 handles them)
            output.push_back(input[i++]);
            continue;
        }
        const auto [cp, consumed] = res.value();
        if (!is_strip_control(cp)) {
            // Keep this codepoint — copy the raw bytes
            for (size_t j = 0; j < consumed; j++) {
                output.push_back(input[i + j]);
            }
        }
        i += consumed;
    }
    return Result<std::string>::Ok(std::move(output));
}

Result<std::string>
TranscriptNormalizer::remove_fillers(std::string_view input) const {
    std::string text(input);
    std::string result;
    result.reserve(text.size());

    // For each filler word, scan and remove.
    // Simple O(N*M) approach is fine for transcripts (< 50k chars)
    for (auto filler : ENGLISH_FILLER_WORDS) {
        std::string temp;
        temp.reserve(text.size());
        size_t pos = 0;

        while (pos < text.size()) {
            size_t found = find_word(std::string_view(text).substr(pos), filler);
            if (found == std::string_view::npos) {
                // No more matches — append the rest
                temp.append(text, pos, std::string::npos);
                break;
            }
            // Append text before the filler
            temp.append(text, pos, found);
            // Skip the filler (and any immediately following comma/space)
            pos += found + filler.size();
            // Skip one trailing space if present
            if (pos < text.size() && text[pos] == ' ') pos++;
        }
        text = std::move(temp);
    }

    return Result<std::string>::Ok(std::move(text));
}

Result<std::string>
TranscriptNormalizer::collapse_whitespace(std::string_view input) const {
    std::string output;
    output.reserve(input.size());

    bool last_was_space = true; // true so we trim leading whitespace
    for (char c : input) {
        if (std::isspace(static_cast<unsigned char>(c))) {
            if (!last_was_space) {
                output.push_back(' ');
                last_was_space = true;
            }
        } else {
            output.push_back(c);
            last_was_space = false;
        }
    }

    // Trim trailing space
    if (!output.empty() && output.back() == ' ') {
        output.pop_back();
    }

    return Result<std::string>::Ok(std::move(output));
}

// ---------------------------------------------------------------------------
// Primary normalize() — orchestrates all steps
// ---------------------------------------------------------------------------
Result<NormalizationResult>
TranscriptNormalizer::normalize(std::string_view input) const {
    // Step 0: Length check before we allocate anything
    if (input.size() > config_.max_input_length) {
        return Result<NormalizationResult>::Err(
            Error{ErrorCode::EXCESSIVE_LENGTH,
                  "Input transcript exceeds maximum allowed length",
                  std::to_string(input.size()) + " chars (max " +
                      std::to_string(config_.max_input_length) + ")"});
    }

    NormalizationResult result;
    result.original_length = input.size();

    std::string current(input);

    // Step 1: Null byte detection + removal
    if (config_.remove_null_bytes) {
        if (detect_null_byte(current)) {
            auto r = remove_null_bytes(current);
            if (r.is_err()) return Result<NormalizationResult>::Err(r.error());
            current = std::move(r.value());
        }
    } else {
        // Even if removal is disabled, flag null bytes as security issue
        if (detect_null_byte(current)) {
            return Result<NormalizationResult>::Err(
                Error{ErrorCode::NULL_BYTE_INJECTION,
                      "Null byte detected in transcript",
                      "null byte removal is disabled — rejecting input"});
        }
    }

    // Step 2: UTF-8 validation and replacement
    if (config_.enforce_utf8_validity) {
        auto r = validate_and_fix_utf8(current);
        if (r.is_err()) return Result<NormalizationResult>::Err(r.error());
        std::string fixed = std::move(r.value());

        // Count replacements
        auto invalid_offsets = find_invalid_utf8_offsets(current);
        result.invalid_utf8_sequences_replaced = invalid_offsets.size();
        current = std::move(fixed);
    }

    // Step 3: Control character stripping
    if (config_.strip_control_chars) {
        auto r = strip_control_chars(current);
        if (r.is_err()) return Result<NormalizationResult>::Err(r.error());
        size_t before = current.size();
        current = std::move(r.value());
        result.control_chars_found = before - current.size();
    }

    // Step 4: Prompt injection detection (does not modify — only flags)
    if (config_.check_prompt_injection) {
        result.prompt_injection_detected = detect_prompt_injection(current);
        if (result.prompt_injection_detected) {
            // Return Err — the Python pipeline should NOT send this to GPT-4o
            return Result<NormalizationResult>::Err(
                Error{ErrorCode::PROMPT_INJECTION_DETECTED,
                      "Transcript contains prompt injection pattern",
                      "review transcript before sending to LLM"});
        }
    }

    // Step 5: Filler word removal
    if (config_.remove_filler_words) {
        auto r = remove_fillers(current);
        if (r.is_err()) return Result<NormalizationResult>::Err(r.error());
        current = std::move(r.value());
        // Note: tracking exact fillers removed omitted for performance in fuzzer
    }

    // Step 6: Whitespace collapsing
    if (config_.collapse_whitespace) {
        auto r = collapse_whitespace(current);
        if (r.is_err()) return Result<NormalizationResult>::Err(r.error());
        current = std::move(r.value());
    }

    // Step 7: Final length check (normalization should not expand significantly)
    if (current.size() > config_.max_output_length) {
        return Result<NormalizationResult>::Err(
            Error{ErrorCode::EXCESSIVE_LENGTH,
                  "Normalized output exceeds maximum allowed length",
                  std::to_string(current.size()) + " chars"});
    }

    result.chars_removed    = (result.original_length > current.size())
                                ? result.original_length - current.size()
                                : 0;
    result.normalized_text  = std::move(current);

    return Result<NormalizationResult>::Ok(std::move(result));
}

} // namespace hardening
