# cmake/FuzzTargets.cmake
#
# Provides add_fuzz_target() — a wrapper that creates a libFuzzer executable
# with correct sanitizer flags and a convenience run_ custom target.
#
# Usage:
#   add_fuzz_target(
#       TARGET         fuzz_audio_validator
#       SOURCES        fuzz/fuzz_audio_validator.cpp
#       CORPUS         corpus/audio_validator
#       MAX_TOTAL_TIME 3600          # seconds (default 3600)
#       TIMEOUT        10            # per-input timeout in seconds (default 10)
#       LINK_LIBS      hardening_lib # additional link libraries
#   )
#
# This generates:
#   - Executable: fuzz_audio_validator
#   - Custom target: run_fuzz_audio_validator   (runs for MAX_TOTAL_TIME seconds)
#   - Custom target: repro_fuzz_audio_validator  (replays a single crash input)

function(add_fuzz_target)
    cmake_parse_arguments(ARG
        ""                                    # options (no-value flags)
        "TARGET;CORPUS;MAX_TOTAL_TIME;TIMEOUT" # single-value keywords
        "SOURCES;LINK_LIBS"                   # multi-value keywords
        ${ARGN}
    )

    if(NOT ARG_TARGET)
        message(FATAL_ERROR "add_fuzz_target: TARGET is required")
    endif()
    if(NOT ARG_SOURCES)
        message(FATAL_ERROR "add_fuzz_target: SOURCES is required")
    endif()

    # Defaults
    if(NOT ARG_MAX_TOTAL_TIME)
        set(ARG_MAX_TOTAL_TIME 3600)
    endif()
    if(NOT ARG_TIMEOUT)
        set(ARG_TIMEOUT 10)
    endif()
    if(NOT ARG_CORPUS)
        set(ARG_CORPUS "corpus/${ARG_TARGET}")
    endif()

    # -----------------------------------------------------------------------
    # Fuzz target executable
    # -----------------------------------------------------------------------
    add_executable(${ARG_TARGET} ${ARG_SOURCES})

    target_link_libraries(${ARG_TARGET} PRIVATE
        hardening_lib
        ${ARG_LINK_LIBS}
    )

    target_include_directories(${ARG_TARGET} PRIVATE
        ${CMAKE_SOURCE_DIR}/include
    )

    # The key: -fsanitize=fuzzer links the libFuzzer engine and provides
    # the main() that calls LLVMFuzzerTestOneInput in a coverage-guided loop.
    # Combined with ASan+UBSan for maximum bug detection per iteration.
    target_compile_options(${ARG_TARGET} PRIVATE
        -fsanitize=fuzzer
        -fsanitize=address
        -fsanitize=undefined
        -fno-omit-frame-pointer
        -fno-sanitize-recover=all
        -g
        -O1    # Optimize enough to stress edge cases, keep symbols readable
    )

    target_link_options(${ARG_TARGET} PRIVATE
        -fsanitize=fuzzer
        -fsanitize=address
        -fsanitize=undefined
    )

    # -----------------------------------------------------------------------
    # run_<target>: one-command fuzzing for CI or developer use
    # -----------------------------------------------------------------------
    set(CRASH_DIR "${CMAKE_SOURCE_DIR}/${ARG_CORPUS}/crashes")
    set(SEED_DIR  "${CMAKE_SOURCE_DIR}/${ARG_CORPUS}/seeds")

    add_custom_target(run_${ARG_TARGET}
        COMMAND
            ${CMAKE_COMMAND} -E make_directory "${CRASH_DIR}"
        COMMAND
            $<TARGET_FILE:${ARG_TARGET}>
            "${SEED_DIR}"
            -max_total_time=${ARG_MAX_TOTAL_TIME}
            -timeout=${ARG_TIMEOUT}
            -artifact_prefix=${CRASH_DIR}/
            -print_final_stats=1
            -detect_leaks=1
            -rss_limit_mb=2048
        DEPENDS ${ARG_TARGET}
        WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
        COMMENT "Fuzzing ${ARG_TARGET} for ${ARG_MAX_TOTAL_TIME}s (seeds: ${SEED_DIR})"
        VERBATIM
    )

    # -----------------------------------------------------------------------
    # merge_<target>: deduplicate corpus after a long run
    # cmake --build build/fuzzer --target merge_fuzz_audio_validator
    # -----------------------------------------------------------------------
    add_custom_target(merge_${ARG_TARGET}
        COMMAND
            $<TARGET_FILE:${ARG_TARGET}>
            -merge=1
            "${SEED_DIR}"
            "${CRASH_DIR}"
        DEPENDS ${ARG_TARGET}
        WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
        COMMENT "Merging ${ARG_TARGET} corpus (deduplication)"
        VERBATIM
    )

    message(STATUS "Fuzz target added: ${ARG_TARGET}")
    message(STATUS "  Seeds:   ${SEED_DIR}")
    message(STATUS "  Crashes: ${CRASH_DIR}")
    message(STATUS "  Run:     cmake --build build/fuzzer --target run_${ARG_TARGET}")
endfunction()
