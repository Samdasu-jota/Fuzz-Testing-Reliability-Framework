# tests/CMakeLists.txt — GoogleTest unit test suite

# Enable GoogleTest discover so ctest knows about all TEST() cases
include(GoogleTest)

# Helper to add a test executable
function(add_hardening_test name sources)
    add_executable(${name} ${sources})
    target_link_libraries(${name}
        PRIVATE
            hardening_lib
            GTest::gtest_main
    )
    target_include_directories(${name} PRIVATE
        ${CMAKE_SOURCE_DIR}/include
    )
    gtest_discover_tests(${name})
endfunction()

add_hardening_test(test_audio_validator     test_audio_validator.cpp)
add_hardening_test(test_transcript_normalizer test_transcript_normalizer.cpp)
add_hardening_test(test_api_response_parser test_api_response_parser.cpp)
add_hardening_test(test_pipeline_state_machine test_pipeline_state_machine.cpp)
add_hardening_test(test_crash_triage        test_crash_triage.cpp)
