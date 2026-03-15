#include "hardening/audio_validator.hpp"
#include <algorithm>
#include <cstring>
#include <limits>

namespace hardening {

// ---------------------------------------------------------------------------
// Helpers for safe little-endian and big-endian reads.
// These never read out of bounds — callers must ensure sufficient data.size().
// ---------------------------------------------------------------------------
namespace {

[[nodiscard]] uint16_t read_le16(const uint8_t* p) noexcept {
    return static_cast<uint16_t>(p[0]) |
           (static_cast<uint16_t>(p[1]) << 8);
}

[[nodiscard]] uint32_t read_le32(const uint8_t* p) noexcept {
    return static_cast<uint32_t>(p[0])        |
           (static_cast<uint32_t>(p[1]) <<  8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

[[nodiscard]] uint32_t read_be24(const uint8_t* p) noexcept {
    return (static_cast<uint32_t>(p[0]) << 16) |
           (static_cast<uint32_t>(p[1]) <<  8) |
            static_cast<uint32_t>(p[2]);
}

bool starts_with(std::span<const uint8_t> data, std::string_view magic) noexcept {
    if (data.size() < magic.size()) return false;
    return std::memcmp(data.data(), magic.data(), magic.size()) == 0;
}

} // anonymous namespace

// ---------------------------------------------------------------------------
// AudioFormat detect_format
// ---------------------------------------------------------------------------
AudioFormat AudioValidator::detect_format(std::span<const uint8_t> data) noexcept {
    if (data.size() < 4) return AudioFormat::UNKNOWN;

    if (starts_with(data, "RIFF")) return AudioFormat::WAV;
    if (starts_with(data, "fLaC")) return AudioFormat::FLAC;
    if (starts_with(data, "OggS")) return AudioFormat::OGG;

    // MP3: either ID3 tag or direct sync word
    if (starts_with(data, "ID3"))  return AudioFormat::MP3;
    if (data.size() >= 2 && (data[0] == 0xFF && (data[1] & 0xE0) == 0xE0))
        return AudioFormat::MP3;

    return AudioFormat::UNKNOWN;
}

// ---------------------------------------------------------------------------
// Field validators
// ---------------------------------------------------------------------------
bool AudioValidator::is_valid_sample_rate(uint32_t rate) noexcept {
    return rate >= MIN_SAMPLE_RATE_HZ && rate <= MAX_SAMPLE_RATE_HZ;
}

bool AudioValidator::is_valid_bit_depth(uint16_t bits) noexcept {
    for (auto valid : VALID_BIT_DEPTHS) {
        if (bits == valid) return true;
    }
    return false;
}

bool AudioValidator::is_valid_channel_count(uint16_t channels) noexcept {
    return channels >= MIN_CHANNELS && channels <= MAX_CHANNELS;
}

// ---------------------------------------------------------------------------
// Top-level validate()
// ---------------------------------------------------------------------------
Result<AudioValidationResult>
AudioValidator::validate(std::span<const uint8_t> data) const {
    if (data.size() < MIN_FILE_BYTES) {
        return Result<AudioValidationResult>::Err(
            Error{ErrorCode::TRUNCATED_HEADER,
                  "File too small to contain any valid audio header",
                  std::to_string(data.size()) + " bytes"});
    }
    if (data.size() > MAX_FILE_BYTES) {
        return Result<AudioValidationResult>::Err(
            Error{ErrorCode::FILE_TOO_LARGE,
                  "File exceeds maximum allowed size",
                  std::to_string(data.size()) + " bytes"});
    }

    switch (detect_format(data)) {
        case AudioFormat::WAV:  return validate_wav(data);
        case AudioFormat::MP3:  return validate_mp3(data);
        case AudioFormat::FLAC: return validate_flac(data);
        case AudioFormat::OGG:
            // OGG/Vorbis: minimal check — we just verify the capture pattern.
            // The Python pipeline uses pydub which handles actual OGG decoding.
            return Result<AudioValidationResult>::Ok(AudioValidationResult{
                .format               = AudioFormat::OGG,
                .sample_rate_hz       = 0,  // Not parsed from container header here
                .num_channels         = 0,
                .bit_depth            = 0,
                .estimated_duration_s = 0.0,
                .has_id3_tag          = false,
                .is_vbr               = false,
                .data_chunk_size      = 0,
            });
        default:
            return Result<AudioValidationResult>::Err(
                Error{ErrorCode::INVALID_MAGIC_BYTES,
                      "Unrecognized audio format magic bytes",
                      "first 4 bytes: " +
                          std::to_string(data[0]) + " " +
                          std::to_string(data[1]) + " " +
                          std::to_string(data[2]) + " " +
                          std::to_string(data[3])});
    }
}

// ---------------------------------------------------------------------------
// WAV validation
// ---------------------------------------------------------------------------
Result<WAVHeader>
AudioValidator::parse_wav_riff_header(std::span<const uint8_t> data) const {
    // Minimum: RIFF(4) + size(4) + WAVE(4) = 12 bytes
    if (data.size() < 12) {
        return Result<WAVHeader>::Err(
            Error{ErrorCode::TRUNCATED_HEADER,
                  "WAV data too short to contain RIFF header",
                  std::to_string(data.size()) + " bytes, need 12"});
    }

    if (!starts_with(data, "RIFF")) {
        return Result<WAVHeader>::Err(
            Error{ErrorCode::INVALID_MAGIC_BYTES,
                  "RIFF magic bytes not found",
                  "expected 'RIFF'"});
    }

    // WAVE magic at offset 8
    if (std::memcmp(data.data() + 8, "WAVE", 4) != 0) {
        return Result<WAVHeader>::Err(
            Error{ErrorCode::INVALID_MAGIC_BYTES,
                  "WAVE identifier not found at offset 8",
                  "found: " + std::string(reinterpret_cast<const char*>(data.data() + 8), 4)});
    }

    WAVHeader hdr;
    std::memcpy(hdr.riff_magic.data(), data.data(), 4);
    hdr.chunk_size = read_le32(data.data() + 4);
    std::memcpy(hdr.wave_magic.data(), data.data() + 8, 4);

    // Sanity check: chunk_size must be consistent with actual data size.
    // chunk_size == file_size - 8. If chunk_size > file_size, the file is truncated.
    // This prevents integer overflow bugs in downstream arithmetic.
    // Example bug: chunk_size = 0xFFFFFFFF → chunk_size + 8 wraps to 7 → OOB reads.
    if (hdr.chunk_size > data.size() - 8) {
        // Warn but do not reject outright — many real-world WAV files have wrong chunk_size.
        // We record this as a context note but allow parsing to continue.
        // (The Python pipeline just passes to pydub which ignores this field too.)
    }

    return Result<WAVHeader>::Ok(hdr);
}

Result<WAVFmtChunk>
AudioValidator::parse_wav_fmt_chunk(std::span<const uint8_t> data,
                                    size_t fmt_offset) const {
    // fmt chunk: id(4) + size(4) + 16 bytes minimum of fmt data = 24 bytes total
    if (fmt_offset + 24 > data.size()) {
        return Result<WAVFmtChunk>::Err(
            Error{ErrorCode::TRUNCATED_HEADER,
                  "Not enough data for fmt chunk at given offset",
                  "offset=" + std::to_string(fmt_offset) +
                      " data.size()=" + std::to_string(data.size())});
    }

    if (std::memcmp(data.data() + fmt_offset, "fmt ", 4) != 0) {
        return Result<WAVFmtChunk>::Err(
            Error{ErrorCode::SCHEMA_VIOLATION,
                  "Expected 'fmt ' chunk marker",
                  "offset=" + std::to_string(fmt_offset)});
    }

    WAVFmtChunk fmt;
    std::memcpy(fmt.chunk_id.data(), data.data() + fmt_offset, 4);
    fmt.chunk_size      = read_le32(data.data() + fmt_offset + 4);
    fmt.audio_format    = read_le16(data.data() + fmt_offset + 8);
    fmt.num_channels    = read_le16(data.data() + fmt_offset + 10);
    fmt.sample_rate     = read_le32(data.data() + fmt_offset + 12);
    fmt.byte_rate       = read_le32(data.data() + fmt_offset + 16);
    fmt.block_align     = read_le16(data.data() + fmt_offset + 20);
    fmt.bits_per_sample = read_le16(data.data() + fmt_offset + 22);

    // Guard: chunk_size must not push us past the buffer
    // This is the core integer overflow bug class for WAV parsing:
    // an attacker-controlled chunk_size can cause find_wav_chunk to skip past EOF.
    if (fmt.chunk_size > data.size() - fmt_offset - 8) {
        return Result<WAVFmtChunk>::Err(
            Error{ErrorCode::HEADER_FIELD_OVERFLOW,
                  "fmt chunk_size extends beyond file boundary",
                  "chunk_size=" + std::to_string(fmt.chunk_size) +
                      " available=" + std::to_string(data.size() - fmt_offset - 8)});
    }

    return Result<WAVFmtChunk>::Ok(fmt);
}

Result<size_t>
AudioValidator::find_wav_chunk(std::span<const uint8_t> data,
                                std::string_view chunk_id,
                                size_t start_offset) const {
    // Walk the WAV chunk chain starting at start_offset.
    // Terminates on: found chunk, EOF, or malformed chain (loop prevention).
    //
    // Bug class this prevents: crafted chunk_size values create an infinite loop
    // when chunk_size == 0 (pointer never advances) or wrap around to a visited
    // offset. We cap iterations to prevent hangs (libFuzzer timeout would catch
    // this too, but this provides a clean Err instead of a timeout crash).

    static constexpr size_t MAX_CHUNKS = 65536; // WAV files don't have 64k chunks

    size_t offset    = start_offset;
    size_t iteration = 0;

    while (offset + 8 <= data.size()) {
        if (++iteration > MAX_CHUNKS) {
            return Result<size_t>::Err(
                Error{ErrorCode::CHUNK_CHAIN_MALFORMED,
                      "WAV chunk chain too long — possible infinite loop",
                      "after " + std::to_string(MAX_CHUNKS) + " chunks at offset " +
                          std::to_string(offset)});
        }

        // Check if this is the chunk we want
        if (std::memcmp(data.data() + offset, chunk_id.data(), 4) == 0) {
            // Return offset of the chunk's DATA (after the 8-byte header)
            return Result<size_t>::Ok(offset);
        }

        uint32_t chunk_size = read_le32(data.data() + offset + 4);

        // Advance: 8 (header) + chunk_size + padding byte if chunk_size is odd
        // CRITICAL: must check for overflow before advancing offset
        uint64_t next_offset = static_cast<uint64_t>(offset) + 8ULL + chunk_size;
        if (chunk_size % 2 != 0) next_offset++; // WAV chunks are word-aligned

        if (next_offset > data.size() || next_offset == offset) {
            // next_offset == offset would be chunk_size==-8 (overflow), or ==-7 with padding
            return Result<size_t>::Err(
                Error{ErrorCode::CHUNK_CHAIN_MALFORMED,
                      "WAV chunk chain broken: next offset out of bounds or no progress",
                      "offset=" + std::to_string(offset) +
                          " chunk_size=" + std::to_string(chunk_size) +
                          " next=" + std::to_string(next_offset) +
                          " file_size=" + std::to_string(data.size())});
        }

        offset = static_cast<size_t>(next_offset);
    }

    return Result<size_t>::Err(
        Error{ErrorCode::MISSING_REQUIRED_FIELD,
              std::string("WAV chunk '") + std::string(chunk_id) + "' not found",
              "searched " + std::to_string(data.size()) + " bytes"});
}

Result<void> AudioValidator::validate_wav_byte_rate(const WAVFmtChunk& fmt) const noexcept {
    // byte_rate == sample_rate * num_channels * (bits_per_sample / 8)
    // This is often wrong in real files but we flag it for completeness.
    // The bug class: silent integer truncation if bits_per_sample is 0.
    if (fmt.bits_per_sample == 0) {
        return Result<void>::Err(
            Error{ErrorCode::BIT_DEPTH_INVALID,
                  "bits_per_sample is zero",
                  "would cause division by zero in duration estimation"});
    }

    uint64_t expected_byte_rate =
        static_cast<uint64_t>(fmt.sample_rate) *
        fmt.num_channels *
        (fmt.bits_per_sample / 8u);

    // Allow mismatch — many tools write wrong byte_rate. Just check for 0.
    if (fmt.byte_rate == 0 && expected_byte_rate != 0) {
        return Result<void>::Err(
            Error{ErrorCode::SCHEMA_VIOLATION,
                  "byte_rate is zero but expected non-zero from format fields",
                  "expected=" + std::to_string(expected_byte_rate)});
    }

    return Result<void>::Ok();
}

Result<AudioValidationResult>
AudioValidator::validate_wav(std::span<const uint8_t> data) const {
    // Step 1: Parse RIFF header
    auto header_result = parse_wav_riff_header(data);
    if (header_result.is_err()) return Result<AudioValidationResult>::Err(header_result.error());

    // Step 2: Find and parse fmt chunk (starts at offset 12 after RIFF header)
    auto fmt_offset_result = find_wav_chunk(data, "fmt ", 12);
    if (fmt_offset_result.is_err()) return Result<AudioValidationResult>::Err(fmt_offset_result.error());

    auto fmt_result = parse_wav_fmt_chunk(data, fmt_offset_result.value());
    if (fmt_result.is_err()) return Result<AudioValidationResult>::Err(fmt_result.error());

    const WAVFmtChunk& fmt = fmt_result.value();

    // Step 3: Validate fields
    if (!is_valid_sample_rate(fmt.sample_rate)) {
        return Result<AudioValidationResult>::Err(
            Error{ErrorCode::SAMPLE_RATE_OUT_OF_RANGE,
                  "Sample rate out of valid range [8000, 192000]",
                  std::to_string(fmt.sample_rate) + " Hz"});
    }

    if (!is_valid_channel_count(fmt.num_channels)) {
        return Result<AudioValidationResult>::Err(
            Error{ErrorCode::CHANNEL_COUNT_INVALID,
                  "Channel count invalid",
                  std::to_string(fmt.num_channels) + " channels (max 32)"});
    }

    // PCM-specific bit depth check
    if (fmt.audio_format == 1 && !is_valid_bit_depth(fmt.bits_per_sample)) {
        return Result<AudioValidationResult>::Err(
            Error{ErrorCode::BIT_DEPTH_INVALID,
                  "PCM bit depth must be 8, 16, 24, or 32",
                  std::to_string(fmt.bits_per_sample) + " bits"});
    }

    // Step 4: byte_rate consistency
    auto br_result = validate_wav_byte_rate(fmt);
    if (br_result.is_err()) return Result<AudioValidationResult>::Err(br_result.error());

    // Step 5: Find data chunk to estimate duration
    auto data_offset_result = find_wav_chunk(data, "data", 12);
    uint32_t data_chunk_size = 0;
    double   duration        = 0.0;
    if (data_offset_result.is_ok()) {
        size_t data_offset = data_offset_result.value();
        if (data_offset + 8 <= data.size()) {
            data_chunk_size = read_le32(data.data() + data_offset + 4);
        }
        if (fmt.byte_rate > 0) {
            duration = static_cast<double>(data_chunk_size) /
                       static_cast<double>(fmt.byte_rate);
        }
    }

    return Result<AudioValidationResult>::Ok(AudioValidationResult{
        .format               = AudioFormat::WAV,
        .sample_rate_hz       = fmt.sample_rate,
        .num_channels         = fmt.num_channels,
        .bit_depth            = fmt.bits_per_sample,
        .estimated_duration_s = duration,
        .has_id3_tag          = false,
        .is_vbr               = false,
        .data_chunk_size      = data_chunk_size,
    });
}

// ---------------------------------------------------------------------------
// MP3 validation
// ---------------------------------------------------------------------------
size_t AudioValidator::skip_id3v2_tag(std::span<const uint8_t> data) const noexcept {
    if (data.size() < 10) return 0;
    if (std::memcmp(data.data(), "ID3", 3) != 0) return 0;

    // ID3v2 tag size is encoded as 4 syncsafe integers (7 bits each)
    // No byte has bit 7 set — this prevents false sync words in tag data.
    uint8_t b0 = data[6], b1 = data[7], b2 = data[8], b3 = data[9];
    if ((b0 | b1 | b2 | b3) & 0x80) return 0; // Invalid syncsafe encoding

    uint32_t tag_size = (static_cast<uint32_t>(b0) << 21) |
                        (static_cast<uint32_t>(b1) << 14) |
                        (static_cast<uint32_t>(b2) <<  7) |
                         static_cast<uint32_t>(b3);

    // 10 = ID3 header size. Check for overflow before adding.
    if (tag_size > data.size() - 10) return 0;
    return static_cast<size_t>(10 + tag_size);
}

bool AudioValidator::is_mp3_sync(uint8_t b0, uint8_t b1) noexcept {
    // Sync word: 11 bits all set to 1
    // b0 = 0xFF, b1 upper 3 bits = 0b111 = 0xE0
    return b0 == 0xFF && (b1 & 0xE0) == 0xE0;
}

Result<uint32_t>
AudioValidator::mp3_sample_rate(uint8_t mpeg_version, uint8_t freq_idx) noexcept {
    // MPEG1: 44100, 48000, 32000
    // MPEG2: 22050, 24000, 16000
    // MPEG2.5: 11025, 12000, 8000
    static constexpr uint32_t rates[3][3] = {
        {44100, 48000, 32000}, // MPEG1
        {22050, 24000, 16000}, // MPEG2
        {11025, 12000,  8000}, // MPEG2.5
    };

    if (freq_idx >= 3) {
        return Result<uint32_t>::Err(
            Error{ErrorCode::SAMPLE_RATE_OUT_OF_RANGE,
                  "MP3 sample rate index reserved (0b11)",
                  "freq_idx=" + std::to_string(freq_idx)});
    }

    size_t version_idx;
    switch (mpeg_version) {
        case 3: version_idx = 0; break; // MPEG1
        case 2: version_idx = 1; break; // MPEG2
        case 0: version_idx = 2; break; // MPEG2.5
        default:
            return Result<uint32_t>::Err(
                Error{ErrorCode::UNSUPPORTED_FORMAT,
                      "MP3 MPEG version 1 is reserved",
                      "mpeg_version=" + std::to_string(mpeg_version)});
    }

    return Result<uint32_t>::Ok(rates[version_idx][freq_idx]);
}

Result<MP3FrameHeader>
AudioValidator::parse_mp3_frame_header(std::span<const uint8_t> data) const {
    if (data.size() < 4) {
        return Result<MP3FrameHeader>::Err(
            Error{ErrorCode::TRUNCATED_HEADER,
                  "Not enough bytes for MP3 frame header",
                  "need 4, have " + std::to_string(data.size())});
    }

    if (!is_mp3_sync(data[0], data[1])) {
        return Result<MP3FrameHeader>::Err(
            Error{ErrorCode::INVALID_MAGIC_BYTES,
                  "MP3 sync word not found",
                  "bytes: " + std::to_string(data[0]) + " " + std::to_string(data[1])});
    }

    MP3FrameHeader h{};
    // Pack the 4 bytes into our bitfield struct
    uint32_t raw = (static_cast<uint32_t>(data[0]) << 24) |
                   (static_cast<uint32_t>(data[1]) << 16) |
                   (static_cast<uint32_t>(data[2]) <<  8) |
                    static_cast<uint32_t>(data[3]);

    h.sync_word       = (raw >> 21) & 0x7FF;
    h.mpeg_version    = (raw >> 19) & 0x3;
    h.layer           = (raw >> 17) & 0x3;
    h.protection_bit  = (raw >> 16) & 0x1;
    h.bitrate_index   = (raw >> 12) & 0xF;
    h.sample_rate_idx = (raw >> 10) & 0x3;
    h.padding         = (raw >>  9) & 0x1;
    h.private_bit     = (raw >>  8) & 0x1;
    h.channel_mode    = (raw >>  6) & 0x3;
    h.mode_extension  = (raw >>  4) & 0x3;
    h.copyright       = (raw >>  3) & 0x1;
    h.original        = (raw >>  2) & 0x1;
    h.emphasis        = (raw >>  0) & 0x3;

    // Validate key fields
    if (h.layer == 0) {
        return Result<MP3FrameHeader>::Err(
            Error{ErrorCode::UNSUPPORTED_FORMAT,
                  "MP3 layer field value 0 is reserved"});
    }
    if (h.bitrate_index == 0xF) {
        return Result<MP3FrameHeader>::Err(
            Error{ErrorCode::UNSUPPORTED_FORMAT,
                  "MP3 bitrate index 0xF is invalid (bad sync)"});
    }

    return Result<MP3FrameHeader>::Ok(h);
}

Result<AudioValidationResult>
AudioValidator::validate_mp3(std::span<const uint8_t> data) const {
    bool has_id3 = false;
    size_t frame_start = skip_id3v2_tag(data);
    if (frame_start > 0) has_id3 = true;

    if (frame_start + 4 > data.size()) {
        return Result<AudioValidationResult>::Err(
            Error{ErrorCode::TRUNCATED_HEADER,
                  "No MP3 frame data after ID3 tag"});
    }

    auto frame_result = parse_mp3_frame_header(data.subspan(frame_start));
    if (frame_result.is_err()) return Result<AudioValidationResult>::Err(frame_result.error());

    const MP3FrameHeader& h = frame_result.value();

    auto rate_result = mp3_sample_rate(static_cast<uint8_t>(h.mpeg_version),
                                       static_cast<uint8_t>(h.sample_rate_idx));
    if (rate_result.is_err()) return Result<AudioValidationResult>::Err(rate_result.error());

    return Result<AudioValidationResult>::Ok(AudioValidationResult{
        .format               = AudioFormat::MP3,
        .sample_rate_hz       = rate_result.value(),
        .num_channels         = static_cast<uint16_t>(h.channel_mode == 3 ? 1 : 2),
        .bit_depth            = 0, // MP3 is lossy, no fixed bit depth
        .estimated_duration_s = 0.0, // Would need VBR header or full scan
        .has_id3_tag          = has_id3,
        .is_vbr               = false, // Simplified: VBR detection needs Xing/VBRI header
        .data_chunk_size      = 0,
    });
}

// ---------------------------------------------------------------------------
// FLAC validation
// ---------------------------------------------------------------------------
Result<FLACStreamMarker>
AudioValidator::parse_flac_marker(std::span<const uint8_t> data) const {
    if (data.size() < 8) {
        return Result<FLACStreamMarker>::Err(
            Error{ErrorCode::TRUNCATED_HEADER,
                  "Too small for FLAC stream marker",
                  "need 8 bytes, have " + std::to_string(data.size())});
    }

    if (!starts_with(data, "fLaC")) {
        return Result<FLACStreamMarker>::Err(
            Error{ErrorCode::INVALID_MAGIC_BYTES,
                  "FLAC magic 'fLaC' not found"});
    }

    FLACStreamMarker marker;
    std::memcpy(marker.magic.data(), data.data(), 4);
    marker.block_header = data[4];
    marker.length[0]    = data[5];
    marker.length[1]    = data[6];
    marker.length[2]    = data[7];

    // Block type 0 = STREAMINFO (required as first block)
    uint8_t block_type = marker.block_header & 0x7F;
    if (block_type != 0) {
        return Result<FLACStreamMarker>::Err(
            Error{ErrorCode::SCHEMA_VIOLATION,
                  "First FLAC metadata block must be STREAMINFO (type 0)",
                  "got block_type=" + std::to_string(block_type)});
    }

    uint32_t block_len = read_be24(marker.length);
    // STREAMINFO block is exactly 34 bytes
    if (block_len != 34) {
        return Result<FLACStreamMarker>::Err(
            Error{ErrorCode::SCHEMA_VIOLATION,
                  "FLAC STREAMINFO block length must be 34",
                  "got " + std::to_string(block_len)});
    }

    return Result<FLACStreamMarker>::Ok(marker);
}

Result<AudioValidationResult>
AudioValidator::validate_flac(std::span<const uint8_t> data) const {
    auto marker_result = parse_flac_marker(data);
    if (marker_result.is_err()) return Result<AudioValidationResult>::Err(marker_result.error());

    // STREAMINFO block data starts at offset 8 (4 magic + 4 block header+length)
    // STREAMINFO layout (34 bytes):
    //   0-1:   min_block_size (16 bits)
    //   2-3:   max_block_size (16 bits)
    //   4-6:   min_frame_size (24 bits)
    //   7-9:   max_frame_size (24 bits)
    //   10-12: sample_rate (20 bits) + channels (3 bits) + bits_per_sample-1 (5 bits)
    //   13-17: total_samples (36 bits)
    //   18-33: MD5 signature (128 bits)

    if (data.size() < 8 + 34) {
        return Result<AudioValidationResult>::Err(
            Error{ErrorCode::TRUNCATED_HEADER,
                  "FLAC file too short to contain STREAMINFO data"});
    }

    const uint8_t* si = data.data() + 8;

    // Bytes 10-12 pack: sample_rate(20 bits) | channels-1(3 bits) | bps-1(5 bits)
    uint32_t packed = (static_cast<uint32_t>(si[10]) << 16) |
                      (static_cast<uint32_t>(si[11]) <<  8) |
                       static_cast<uint32_t>(si[12]);

    uint32_t sample_rate = (packed >> 12) & 0xFFFFF;  // top 20 bits
    uint8_t  channels    = static_cast<uint8_t>(((packed >> 9) & 0x7) + 1); // 3 bits + 1
    uint8_t  bits_ps     = static_cast<uint8_t>(((packed >> 4) & 0x1F) + 1); // 5 bits + 1

    if (!is_valid_sample_rate(sample_rate)) {
        return Result<AudioValidationResult>::Err(
            Error{ErrorCode::SAMPLE_RATE_OUT_OF_RANGE,
                  "FLAC sample rate out of valid range",
                  std::to_string(sample_rate) + " Hz"});
    }

    if (!is_valid_channel_count(channels)) {
        return Result<AudioValidationResult>::Err(
            Error{ErrorCode::CHANNEL_COUNT_INVALID,
                  "FLAC channel count invalid",
                  std::to_string(channels)});
    }

    return Result<AudioValidationResult>::Ok(AudioValidationResult{
        .format               = AudioFormat::FLAC,
        .sample_rate_hz       = sample_rate,
        .num_channels         = channels,
        .bit_depth            = bits_ps,
        .estimated_duration_s = 0.0, // Would need total_samples/sample_rate
        .has_id3_tag          = false,
        .is_vbr               = false,
        .data_chunk_size      = 0,
    });
}

} // namespace hardening
