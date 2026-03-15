# src/CMakeLists.txt — builds the hardening_lib static library

add_library(hardening_lib STATIC
    audio_validator.cpp
    transcript_normalizer.cpp
    api_response_parser.cpp
    pipeline_state_machine.cpp
    crash_triage.cpp
    fault_injector.cpp
    corpus_manager.cpp
)

target_include_directories(hardening_lib
    PUBLIC
        ${CMAKE_SOURCE_DIR}/include
)

target_link_libraries(hardening_lib
    PUBLIC
        nlohmann_json::nlohmann_json
        utf8cpp
)

# C++20 is already set globally; enforce it here explicitly for clarity
set_target_properties(hardening_lib PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
)
