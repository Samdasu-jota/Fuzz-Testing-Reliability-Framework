# fuzz/CMakeLists.txt — libFuzzer fuzz targets
# Only included when ENABLE_FUZZING=ON (enforced by root CMakeLists.txt)

# Convenience: each target gets its own 1-hour run target by default.
# Longer targets (JSON parser) warrant more time.

add_fuzz_target(
    TARGET         fuzz_audio_validator
    SOURCES        fuzz_audio_validator.cpp
    CORPUS         corpus/audio_validator
    MAX_TOTAL_TIME 3600
    TIMEOUT        10
)

add_fuzz_target(
    TARGET         fuzz_transcript_normalizer
    SOURCES        fuzz_transcript_normalizer.cpp
    CORPUS         corpus/transcript_normalizer
    MAX_TOTAL_TIME 3600
    TIMEOUT        5
)

add_fuzz_target(
    TARGET         fuzz_json_parser
    SOURCES        fuzz_json_parser.cpp
    CORPUS         corpus/json_parser
    MAX_TOTAL_TIME 14400   # 4 hours — JSON parser has the most code paths
    TIMEOUT        10
    LINK_LIBS      nlohmann_json::nlohmann_json
)

add_fuzz_target(
    TARGET         fuzz_pipeline_state_machine
    SOURCES        fuzz_pipeline_state_machine.cpp
    CORPUS         corpus/pipeline_state_machine
    MAX_TOTAL_TIME 1800   # 30 min — state machine is simple, saturates fast
    TIMEOUT        5
)
