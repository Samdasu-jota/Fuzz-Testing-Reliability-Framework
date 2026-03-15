#pragma once

// audio_validator.hpp — Binary audio header parser and validator.
//
// This component mirrors the Python pipeline's audio_processing.py stage, which
// accepts WAV/MP3/FLAC/M4A files uploaded by users and passes them through
// pydub + ffmpeg. The Python code trusts that pydub will reject malformed files,
// but pydub delegates format detection to ffmpeg which has its own bug surface.
//
// This C++ validator is the hardening layer: it parses the binary header format
// directly, enforces constraints that the Python pipeline assumes are true, and
// serves as the fuzz target for discovering integer overflows, OOB reads, and
// infinite loops in header traversal logic.
//
// Fuzzing targets:
//   - fuzz_audio_validator.cpp: raw bytes (finds magic-byte and truncation crashes)
//   - fuzz_audio_validator_structured.cpp: FuzzedDataProvider WAV builder
//     (finds integer overflow in chunk_size arithmetic and invalid field combos)

#include "result.hpp"
#include <array>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace hardening {

// ---------------------------------------------------------------------------
// Format detection
// ---------------------------------------------------------------------------
enum class AudioFormat : uint8_t {
    WAV,
    MP3,
    FLAC,
    OGG,
    UNKNOWN
};

// ---------------------------------------------------------------------------
// Raw header structs — laid out to match the actual binary formats.
// All fields are read as little-endian (WAV) or big-endian (FLAC) per spec.
// ---------------------------------------------------------------------------

// WAV RIFF header (44 bytes minimum for PCM)
struct WAVHeader {
    std::array<char, 4> riff_magic;      // "RIFF"
    uint32_t            chunk_size;      // File size - 8. CRITICAL: overflow risk if > 4GB
    std::array<char, 4> wave_magic;      // "WAVE"
};

// WAV fmt sub-chunk
struct WAVFmtChunk {
    std::array<char, 4> chunk_id;        // "fmt "
    uint32_t            chunk_size;      // 16 for PCM, 18 or 40 for extended
    uint16_t            audio_format;    // 1 = PCM, 3 = IEEE float, 6 = alaw, 7 = mulaw
    uint16_t            num_channels;    // 1 = mono, 2 = stereo, up to 65535
    uint32_t            sample_rate;     // Hz: typically 8000, 16000, 44100, 48000
    uint32_t            byte_rate;       // sample_rate * num_channels * bits_per_sample / 8
    uint16_t            block_align;     // num_channels * bits_per_sample / 8
    uint16_t            bits_per_sample; // Valid: 8, 16, 24, 32
};

// MP3 frame header (4 bytes, packed bitfields)
struct MP3FrameHeader {
    uint32_t sync_word      : 11;  // Must be 0x7FF (all ones)
    uint32_t mpeg_version   :  2;  // 0=MPEG2.5, 1=reserved, 2=MPEG2, 3=MPEG1
    uint32_t layer          :  2;  // 1=LayerIII, 2=LayerII, 3=LayerI (NOT 0)
    uint32_t protection_bit :  1;  // 0=protected by CRC
    uint32_t bitrate_index  :  4;  // 0=free, 0xF=bad
    uint32_t sample_rate_idx:  2;  // Index into frequency table per MPEG version
    uint32_t padding        :  1;
    uint32_t private_bit    :  1;
    uint32_t channel_mode   :  2;  // 0=stereo, 1=joint, 2=dual, 3=mono
    uint32_t mode_extension :  2;
    uint32_t copyright      :  1;
    uint32_t original       :  1;
    uint32_t emphasis       :  2;
};

// FLAC stream marker (minimal, just the magic + first metadata block header)
struct FLACStreamMarker {
    std::array<char, 4> magic;       // "fLaC"
    uint8_t             block_header; // Bit 7 = last-metadata-block flag, bits 6-0 = block type
    uint8_t             length[3];    // 24-bit big-endian length of this metadata block
};

// ---------------------------------------------------------------------------
// Validated result
// ---------------------------------------------------------------------------
struct AudioValidationResult {
    AudioFormat format;
    uint32_t    sample_rate_hz;
    uint16_t    num_channels;
    uint16_t    bit_depth;           // 0 for formats where this is N/A (OGG)
    double      estimated_duration_s; // Derived from header fields; not decoded
    bool        has_id3_tag;          // MP3 only
    bool        is_vbr;               // MP3 only — VBR makes duration estimates unreliable
    uint32_t    data_chunk_size;      // WAV only — size of the audio data chunk
};

// ---------------------------------------------------------------------------
// AudioValidator
// ---------------------------------------------------------------------------
class AudioValidator {
public:
    // Constraints matching the Python pipeline's AudioProcessing stage limits.
    // Any audio that passes these constraints is safe to hand to pydub/ffmpeg.
    static constexpr uint32_t MIN_SAMPLE_RATE_HZ  = 8000;
    static constexpr uint32_t MAX_SAMPLE_RATE_HZ  = 192000;
    static constexpr uint16_t MIN_CHANNELS        = 1;
    static constexpr uint16_t MAX_CHANNELS        = 32;  // pydub limit
    static constexpr size_t   MIN_FILE_BYTES       = 12;  // Smallest valid header
    static constexpr size_t   MAX_FILE_BYTES       = 500ULL * 1024 * 1024; // 500 MB

    // Valid PCM bit depths
    static constexpr std::array<uint16_t, 4> VALID_BIT_DEPTHS = {8, 16, 24, 32};

    explicit AudioValidator() = default;

    // Primary entry point — detects format and dispatches.
    // Returns Err on any malformed input (never crashes on arbitrary bytes).
    [[nodiscard]] Result<AudioValidationResult>
    validate(std::span<const uint8_t> data) const;

    // Format-specific validators — exposed for targeted unit tests and fuzz targets
    [[nodiscard]] Result<AudioValidationResult>
    validate_wav(std::span<const uint8_t> data) const;

    [[nodiscard]] Result<AudioValidationResult>
    validate_mp3(std::span<const uint8_t> data) const;

    [[nodiscard]] Result<AudioValidationResult>
    validate_flac(std::span<const uint8_t> data) const;

    // Low-level parsers — exposed for fuzz targets that want to test individual
    // parsing steps without the top-level format dispatch.
    [[nodiscard]] Result<WAVHeader>
    parse_wav_riff_header(std::span<const uint8_t> data) const;

    [[nodiscard]] Result<WAVFmtChunk>
    parse_wav_fmt_chunk(std::span<const uint8_t> data, size_t fmt_offset) const;

    [[nodiscard]] Result<MP3FrameHeader>
    parse_mp3_frame_header(std::span<const uint8_t> data) const;

    [[nodiscard]] Result<FLACStreamMarker>
    parse_flac_marker(std::span<const uint8_t> data) const;

    // Format detection from magic bytes only (no validation)
    [[nodiscard]] static AudioFormat detect_format(std::span<const uint8_t> data) noexcept;

    // Field validators — useful in unit tests for boundary conditions
    [[nodiscard]] static bool is_valid_sample_rate(uint32_t rate) noexcept;
    [[nodiscard]] static bool is_valid_bit_depth(uint16_t bits) noexcept;
    [[nodiscard]] static bool is_valid_channel_count(uint16_t channels) noexcept;

private:
    // Find a named WAV chunk (e.g., "data", "fmt ") starting from offset.
    // Returns the offset of the chunk's data (after the 8-byte id+size header),
    // or Err if the chunk is not found or the chain is malformed.
    [[nodiscard]] Result<size_t>
    find_wav_chunk(std::span<const uint8_t> data,
                   std::string_view chunk_id,
                   size_t start_offset) const;

    // Skip an ID3v2 tag at the start of an MP3 file.
    // Returns offset of first MP3 frame (after ID3 tag), or 0 if no ID3 tag.
    [[nodiscard]] size_t
    skip_id3v2_tag(std::span<const uint8_t> data) const noexcept;

    // Verify an MP3 sync word in a 2-byte window.
    [[nodiscard]] static bool
    is_mp3_sync(uint8_t b0, uint8_t b1) noexcept;

    // Derive sample rate from MP3 frame header's frequency index.
    [[nodiscard]] static Result<uint32_t>
    mp3_sample_rate(uint8_t mpeg_version, uint8_t freq_idx) noexcept;

    // Derive frame size in bytes from MP3 frame header for traversal.
    [[nodiscard]] static Result<size_t>
    mp3_frame_size(const MP3FrameHeader& h) noexcept;

    // Validate WAV byte_rate consistency: byte_rate == sample_rate * channels * (bits/8)
    // Returns Err with SCHEMA_VIOLATION if inconsistent.
    [[nodiscard]] Result<void>
    validate_wav_byte_rate(const WAVFmtChunk& fmt) const noexcept;
};

} // namespace hardening
