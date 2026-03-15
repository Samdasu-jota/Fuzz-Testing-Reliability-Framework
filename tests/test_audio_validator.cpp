#include "hardening/audio_validator.hpp"
#include <gtest/gtest.h>
#include <vector>
#include <cstring>

using namespace hardening;

// ---------------------------------------------------------------------------
// Helper: build a minimal valid WAV header (44 bytes, 0 samples)
// ---------------------------------------------------------------------------
static std::vector<uint8_t> make_minimal_wav(
    uint32_t sample_rate  = 16000,
    uint16_t num_channels = 1,
    uint16_t bits_per_sample = 16,
    uint16_t audio_format = 1) {

    std::vector<uint8_t> wav(44, 0);
    auto le16 = [](uint8_t* p, uint16_t v) { p[0]=v&0xFF; p[1]=(v>>8)&0xFF; };
    auto le32 = [](uint8_t* p, uint32_t v) {
        p[0]=v&0xFF; p[1]=(v>>8)&0xFF; p[2]=(v>>16)&0xFF; p[3]=(v>>24)&0xFF; };

    std::memcpy(wav.data(),      "RIFF", 4);
    le32(wav.data() + 4, 36);         // chunk_size
    std::memcpy(wav.data() + 8,  "WAVE", 4);
    std::memcpy(wav.data() + 12, "fmt ", 4);
    le32(wav.data() + 16, 16);        // fmt chunk_size
    le16(wav.data() + 20, audio_format);
    le16(wav.data() + 22, num_channels);
    le32(wav.data() + 24, sample_rate);
    le32(wav.data() + 28, sample_rate * num_channels * (bits_per_sample / 8));
    le16(wav.data() + 32, static_cast<uint16_t>(num_channels * (bits_per_sample / 8)));
    le16(wav.data() + 34, bits_per_sample);
    std::memcpy(wav.data() + 36, "data", 4);
    le32(wav.data() + 40, 0);         // data chunk_size = 0 samples
    return wav;
}

// ---------------------------------------------------------------------------
// Format detection
// ---------------------------------------------------------------------------
TEST(AudioValidatorDetect, DetectsWAV) {
    auto wav = make_minimal_wav();
    EXPECT_EQ(AudioValidator::detect_format(wav), AudioFormat::WAV);
}

TEST(AudioValidatorDetect, DetectsMPEGID3) {
    std::vector<uint8_t> mp3 = {'I','D','3', 0x03, 0x00, 0x00, 0,0,0,0};
    EXPECT_EQ(AudioValidator::detect_format(mp3), AudioFormat::MP3);
}

TEST(AudioValidatorDetect, DetectsFLAC) {
    std::vector<uint8_t> flac = {'f','L','a','C', 0,0,0,0};
    EXPECT_EQ(AudioValidator::detect_format(flac), AudioFormat::FLAC);
}

TEST(AudioValidatorDetect, DetectsUnknown) {
    std::vector<uint8_t> junk = {0xDE, 0xAD, 0xBE, 0xEF};
    EXPECT_EQ(AudioValidator::detect_format(junk), AudioFormat::UNKNOWN);
}

TEST(AudioValidatorDetect, TooShort) {
    std::vector<uint8_t> tiny = {0x52};
    EXPECT_EQ(AudioValidator::detect_format(tiny), AudioFormat::UNKNOWN);
}

// ---------------------------------------------------------------------------
// WAV validation — valid inputs
// ---------------------------------------------------------------------------
TEST(AudioValidatorWAV, ValidMonoPCM16kHz) {
    auto wav = make_minimal_wav(16000, 1, 16);
    AudioValidator v;
    auto r = v.validate_wav(wav);
    ASSERT_TRUE(r.is_ok()) << r.error().message;
    EXPECT_EQ(r.value().sample_rate_hz,  16000u);
    EXPECT_EQ(r.value().num_channels,    1u);
    EXPECT_EQ(r.value().bit_depth,       16u);
    EXPECT_EQ(r.value().format,          AudioFormat::WAV);
}

TEST(AudioValidatorWAV, ValidStereo44100Hz24bit) {
    auto wav = make_minimal_wav(44100, 2, 24);
    AudioValidator v;
    auto r = v.validate_wav(wav);
    ASSERT_TRUE(r.is_ok()) << r.error().message;
    EXPECT_EQ(r.value().sample_rate_hz, 44100u);
    EXPECT_EQ(r.value().num_channels,   2u);
    EXPECT_EQ(r.value().bit_depth,      24u);
}

TEST(AudioValidatorWAV, ValidBoundaryRates) {
    AudioValidator v;
    EXPECT_TRUE(v.validate_wav(make_minimal_wav(8000)).is_ok());
    EXPECT_TRUE(v.validate_wav(make_minimal_wav(192000)).is_ok());
}

// ---------------------------------------------------------------------------
// WAV validation — invalid inputs (error cases)
// ---------------------------------------------------------------------------
TEST(AudioValidatorWAV, RejectsTooSmall) {
    std::vector<uint8_t> tiny = {'R','I','F','F'};
    AudioValidator v;
    auto r = v.validate_wav(tiny);
    ASSERT_TRUE(r.is_err());
    EXPECT_EQ(r.error().code, ErrorCode::TRUNCATED_HEADER);
}

TEST(AudioValidatorWAV, RejectsWrongMagic) {
    std::vector<uint8_t> junk(44, 0);
    std::memcpy(junk.data(), "JUNK", 4);
    AudioValidator v;
    auto r = v.validate_wav(junk);
    ASSERT_TRUE(r.is_err());
    EXPECT_EQ(r.error().code, ErrorCode::INVALID_MAGIC_BYTES);
}

TEST(AudioValidatorWAV, RejectsZeroSampleRate) {
    auto wav = make_minimal_wav(0);
    AudioValidator v;
    auto r = v.validate_wav(wav);
    ASSERT_TRUE(r.is_err());
    EXPECT_EQ(r.error().code, ErrorCode::SAMPLE_RATE_OUT_OF_RANGE);
}

TEST(AudioValidatorWAV, RejectsSampleRateTooHigh) {
    auto wav = make_minimal_wav(200000);
    AudioValidator v;
    auto r = v.validate_wav(wav);
    ASSERT_TRUE(r.is_err());
    EXPECT_EQ(r.error().code, ErrorCode::SAMPLE_RATE_OUT_OF_RANGE);
}

TEST(AudioValidatorWAV, RejectsZeroChannels) {
    auto wav = make_minimal_wav(16000, 0);
    AudioValidator v;
    auto r = v.validate_wav(wav);
    ASSERT_TRUE(r.is_err());
    EXPECT_EQ(r.error().code, ErrorCode::CHANNEL_COUNT_INVALID);
}

TEST(AudioValidatorWAV, RejectsInvalidBitDepth) {
    auto wav = make_minimal_wav(16000, 1, 7); // 7-bit PCM doesn't exist
    AudioValidator v;
    auto r = v.validate_wav(wav);
    ASSERT_TRUE(r.is_err());
    EXPECT_EQ(r.error().code, ErrorCode::BIT_DEPTH_INVALID);
}

// The integer overflow bug this project is designed to catch:
TEST(AudioValidatorWAV, HandlesChunkSizeOverflow) {
    auto wav = make_minimal_wav(16000, 1, 16);
    // Overwrite chunk_size with 0xFFFFFFFF — the overflow bait
    wav[4] = 0xFF; wav[5] = 0xFF; wav[6] = 0xFF; wav[7] = 0xFF;
    AudioValidator v;
    // Must not crash — either Ok or Err is acceptable
    auto r = v.validate_wav(wav);
    (void)r;
}

// ---------------------------------------------------------------------------
// Top-level validate() dispatches correctly
// ---------------------------------------------------------------------------
TEST(AudioValidatorTopLevel, DispatchesWAV) {
    auto wav = make_minimal_wav();
    AudioValidator v;
    auto r = v.validate(wav);
    ASSERT_TRUE(r.is_ok()) << r.error().message;
    EXPECT_EQ(r.value().format, AudioFormat::WAV);
}

TEST(AudioValidatorTopLevel, RejectsEmpty) {
    AudioValidator v;
    auto r = v.validate({});
    ASSERT_TRUE(r.is_err());
    EXPECT_EQ(r.error().code, ErrorCode::TRUNCATED_HEADER);
}

TEST(AudioValidatorTopLevel, RejectsUnknownFormat) {
    std::vector<uint8_t> junk = {0xDE,0xAD,0xBE,0xEF,0x01,0x02,0x03,0x04,
                                   0x05,0x06,0x07,0x08,0x09,0x0A,0x0B,0x0C};
    AudioValidator v;
    auto r = v.validate(junk);
    ASSERT_TRUE(r.is_err());
    EXPECT_EQ(r.error().code, ErrorCode::INVALID_MAGIC_BYTES);
}

// ---------------------------------------------------------------------------
// DTC code mapping
// ---------------------------------------------------------------------------
TEST(ErrorDTCCode, AudioErrorsMapsToAUD001) {
    Error e{ErrorCode::INVALID_MAGIC_BYTES, "test"};
    EXPECT_EQ(e.dtc_code(), "AUD-001");
}

TEST(ErrorDTCCode, SampleRateErrorMapsToAUD002) {
    Error e{ErrorCode::SAMPLE_RATE_OUT_OF_RANGE, "test"};
    EXPECT_EQ(e.dtc_code(), "AUD-002");
}

TEST(ErrorDTCCode, SchemaViolationMapsToFBK003) {
    Error e{ErrorCode::SCHEMA_VIOLATION, "test"};
    EXPECT_EQ(e.dtc_code(), "FBK-003");
}
