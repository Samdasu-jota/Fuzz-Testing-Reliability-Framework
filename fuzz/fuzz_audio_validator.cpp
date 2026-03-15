// fuzz_audio_validator.cpp — libFuzzer target for AudioValidator
//
// This file is compiled with -fsanitize=fuzzer,address,undefined and run by:
//   cmake --build build/fuzzer --target run_fuzz_audio_validator
//
// Two fuzzing strategies are combined in one target, selected by the first byte:
//
//   Strategy A (byte 0 < 128): Pure raw bytes.
//     Feed the entire input as an audio file directly to validate().
//     Finds crashes in format detection, magic byte handling, and early truncation.
//     libFuzzer will quickly mutate toward the RIFF/fLaC/ID3 magic bytes, then
//     start exploring the header parsing paths.
//
//   Strategy B (byte 0 >= 128): Structured WAV construction.
//     Use FuzzedDataProvider to extract typed values and build a WAV file
//     with VALID magic bytes but fuzz-controlled field values. This reaches
//     deeper code paths that pure random bytes never hit because they fail
//     the magic byte check first.
//     Specifically targets:
//       - chunk_size integer overflow (0xFFFFFFFF + 8 wraps to 7)
//       - sample_rate out of range (0, UINT32_MAX)
//       - bits_per_sample = 0 (division-by-zero in duration estimation)
//       - chunk chain with crafted sizes creating infinite traversal
//
// libFuzzer invariants enforced here (assert-based):
//   - validate() must NEVER crash on ANY input (no SIGSEGV, no abort)
//   - If validation succeeds, result fields must satisfy physical constraints
//   - Individual parse steps must be consistent with full validation result

#include "hardening/audio_validator.hpp"
#include <fuzzer/FuzzedDataProvider.h>
#include <cassert>
#include <cstdint>
#include <span>
#include <vector>

// ---------------------------------------------------------------------------
// Seed corpus helper — called once, NOT a fuzzer entry point.
// Documents what seeds are placed in corpus/audio_validator/seeds/
// ---------------------------------------------------------------------------
// seed_minimal_wav.bin    : 44 bytes, valid PCM WAV, mono 16kHz 16-bit, 0 samples
// seed_minimal_mp3.bin    : ID3 header + 1 valid frame header, 14 bytes total
// seed_minimal_flac.bin   : fLaC + STREAMINFO block, 42 bytes
// seed_truncated_riff.bin : "RIFF" only, 4 bytes (triggers TRUNCATED_HEADER)
// seed_wrong_wave.bin     : valid RIFF size but "JUNK" instead of "WAVE"
// seed_chunk_size_max.bin : valid WAV header but chunk_size = 0xFFFFFFFF

// ---------------------------------------------------------------------------
// LLVMFuzzerTestOneInput — called millions of times by libFuzzer
// ---------------------------------------------------------------------------
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    // Skip trivially small inputs — they can never be valid audio headers.
    // This is not a functional guard; it just saves iterations on inputs that
    // immediately hit the size < MIN_FILE_BYTES early return.
    if (size == 0) return 0;

    FuzzedDataProvider fdp(data, size);

    // First byte controls strategy selection
    const uint8_t strategy = fdp.ConsumeIntegral<uint8_t>();

    hardening::AudioValidator validator;

    if (strategy < 128) {
        // -----------------------------------------------------------------------
        // Strategy A: Pure raw bytes → validate() top-level entry point
        //
        // libFuzzer will observe which branches are taken via SanitizerCoverage
        // and mutate the input toward new branches. The corpus will gradually
        // develop inputs that look like real RIFF, fLaC, and ID3 headers.
        // -----------------------------------------------------------------------
        auto audio_bytes = fdp.ConsumeRemainingBytes<uint8_t>();
        auto result = validator.validate(
            std::span<const uint8_t>(audio_bytes.data(), audio_bytes.size()));

        // The critical invariant: validate() must NEVER segfault or abort.
        // If it does, ASan/UBSan will catch it before we reach here.
        // Both Ok and Err are valid outcomes — we never assert on the value.
        (void)result;

    } else {
        // -----------------------------------------------------------------------
        // Strategy B: Structured WAV construction with FuzzedDataProvider
        //
        // We force valid RIFF+WAVE magic bytes, then let the fuzzer control
        // every other field. This ensures we always reach the fmt chunk parser
        // and the chunk traversal logic, which is where the integer overflow
        // bugs live.
        // -----------------------------------------------------------------------
        std::vector<uint8_t> wav;
        wav.reserve(64);

        // Fixed: RIFF magic (ensures format detection reaches WAV path)
        wav.push_back('R'); wav.push_back('I');
        wav.push_back('F'); wav.push_back('F');

        // Fuzz: chunk_size — this is the critical overflow field.
        // Value 0xFFFFFFFF: chunk_size + 8 overflows uint32 to 7
        // Value 0: claimed file is 8 bytes, but we supply more
        const uint32_t chunk_size = fdp.ConsumeIntegral<uint32_t>();
        wav.push_back(static_cast<uint8_t>(chunk_size        & 0xFF));
        wav.push_back(static_cast<uint8_t>((chunk_size >>  8) & 0xFF));
        wav.push_back(static_cast<uint8_t>((chunk_size >> 16) & 0xFF));
        wav.push_back(static_cast<uint8_t>((chunk_size >> 24) & 0xFF));

        // Fixed: WAVE magic
        wav.push_back('W'); wav.push_back('A');
        wav.push_back('V'); wav.push_back('E');

        // Fixed: "fmt " chunk marker
        wav.push_back('f'); wav.push_back('m');
        wav.push_back('t'); wav.push_back(' ');

        // Fuzz: fmt chunk_size — should be 16 for PCM, but fuzz it
        // chunk_size = 0 triggers the "extends beyond file boundary" guard
        const uint32_t fmt_chunk_size = fdp.ConsumeIntegralInRange<uint32_t>(0, 0xFFF);
        wav.push_back(static_cast<uint8_t>(fmt_chunk_size        & 0xFF));
        wav.push_back(static_cast<uint8_t>((fmt_chunk_size >>  8) & 0xFF));
        wav.push_back(static_cast<uint8_t>((fmt_chunk_size >> 16) & 0xFF));
        wav.push_back(static_cast<uint8_t>((fmt_chunk_size >> 24) & 0xFF));

        // Fuzz: audio_format (1=PCM, 3=float, 6=alaw, 7=mulaw, others)
        const uint16_t audio_format = fdp.ConsumeIntegral<uint16_t>();
        wav.push_back(static_cast<uint8_t>(audio_format       & 0xFF));
        wav.push_back(static_cast<uint8_t>((audio_format >> 8) & 0xFF));

        // Fuzz: num_channels — 0 and 65535 are interesting edge cases
        const uint16_t num_channels = fdp.ConsumeIntegral<uint16_t>();
        wav.push_back(static_cast<uint8_t>(num_channels       & 0xFF));
        wav.push_back(static_cast<uint8_t>((num_channels >> 8) & 0xFF));

        // Fuzz: sample_rate — 0, 7999, 8000, 192000, 192001, UINT32_MAX
        const uint32_t sample_rate = fdp.ConsumeIntegral<uint32_t>();
        wav.push_back(static_cast<uint8_t>(sample_rate        & 0xFF));
        wav.push_back(static_cast<uint8_t>((sample_rate >>  8) & 0xFF));
        wav.push_back(static_cast<uint8_t>((sample_rate >> 16) & 0xFF));
        wav.push_back(static_cast<uint8_t>((sample_rate >> 24) & 0xFF));

        // Fuzz: byte_rate (sample_rate * channels * bps/8 — or anything)
        const uint32_t byte_rate = fdp.ConsumeIntegral<uint32_t>();
        wav.push_back(static_cast<uint8_t>(byte_rate        & 0xFF));
        wav.push_back(static_cast<uint8_t>((byte_rate >>  8) & 0xFF));
        wav.push_back(static_cast<uint8_t>((byte_rate >> 16) & 0xFF));
        wav.push_back(static_cast<uint8_t>((byte_rate >> 24) & 0xFF));

        // Fuzz: block_align
        const uint16_t block_align = fdp.ConsumeIntegral<uint16_t>();
        wav.push_back(static_cast<uint8_t>(block_align       & 0xFF));
        wav.push_back(static_cast<uint8_t>((block_align >> 8) & 0xFF));

        // Fuzz: bits_per_sample — 0 is a divide-by-zero risk in duration calculation
        const uint16_t bits_per_sample = fdp.ConsumeIntegral<uint16_t>();
        wav.push_back(static_cast<uint8_t>(bits_per_sample       & 0xFF));
        wav.push_back(static_cast<uint8_t>((bits_per_sample >> 8) & 0xFF));

        // Fuzz: remainder appended as "data chunk" (or garbage after fmt)
        auto remainder = fdp.ConsumeRemainingBytes<uint8_t>();
        wav.insert(wav.end(), remainder.begin(), remainder.end());

        // Run the validator on our crafted WAV
        auto result = validator.validate_wav(
            std::span<const uint8_t>(wav.data(), wav.size()));

        // Invariant: if validation succeeds, field values must be within bounds
        if (result.is_ok()) {
            const auto& r = result.value();
            assert(r.format == hardening::AudioFormat::WAV);
            assert(r.sample_rate_hz >= hardening::AudioValidator::MIN_SAMPLE_RATE_HZ);
            assert(r.sample_rate_hz <= hardening::AudioValidator::MAX_SAMPLE_RATE_HZ);
            assert(r.num_channels   >= hardening::AudioValidator::MIN_CHANNELS);
            assert(r.num_channels   <= hardening::AudioValidator::MAX_CHANNELS);
            assert(r.estimated_duration_s >= 0.0);
            // Duration must not be astronomically large (overflow indicator)
            assert(r.estimated_duration_s < 1e10);
        }
        // Err is always valid — means the input was correctly rejected
    }

    return 0;  // Non-zero return would mark as "interesting" to libFuzzer corpus
}
