# cmake/SanitizerPresets.cmake
# Applies sanitizer instrumentation flags globally.
#
# Design decisions:
#   - ASan and MSan are mutually exclusive (different heap interception approaches).
#   - libFuzzer instrumentation uses -fsanitize=fuzzer-no-link at the library level;
#     the link-time -fsanitize=fuzzer is applied per fuzz target in FuzzTargets.cmake.
#   - All flags go on both compile and link so that sanitizer runtime libraries
#     are correctly linked.

function(apply_sanitizer_flags)
    set(FLAGS "")

    if(ENABLE_MSAN AND ENABLE_ASAN)
        message(FATAL_ERROR
            "ENABLE_ASAN and ENABLE_MSAN cannot both be ON. "
            "They use different heap interception mechanisms and produce false positives when combined. "
            "Use the 'asan' preset OR the 'msan' preset.")
    endif()

    if(ENABLE_ASAN)
        list(APPEND FLAGS
            -fsanitize=address
            -fno-omit-frame-pointer          # Needed for useful stack traces
            -fno-optimize-sibling-calls      # Prevents tail-call elision hiding frames
        )
        message(STATUS "Sanitizer: AddressSanitizer ON")
        message(STATUS "  Runtime env: ASAN_OPTIONS=detect_leaks=1:halt_on_error=1:abort_on_error=1")
    endif()

    if(ENABLE_UBSAN)
        list(APPEND FLAGS
            -fsanitize=undefined
            -fsanitize=integer               # Signed/unsigned overflow
            -fsanitize=nullability           # Null pointer attribute violations
            -fsanitize=implicit-conversion   # Implicit truncation / sign change
            -fno-sanitize-recover=all        # Abort immediately on first UBSan hit
        )
        message(STATUS "Sanitizer: UndefinedBehaviorSanitizer ON")
        message(STATUS "  Runtime env: UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1")
    endif()

    if(ENABLE_MSAN)
        list(APPEND FLAGS
            -fsanitize=memory
            -fsanitize-memory-track-origins=2   # Full origin tracking (slower but clearer)
            -fno-omit-frame-pointer
        )
        message(STATUS "Sanitizer: MemorySanitizer ON")
        message(STATUS "  NOTE: MSan requires all linked libraries also built with MSan")
    endif()

    if(ENABLE_TSAN)
        list(APPEND FLAGS
            -fsanitize=thread
            -fno-omit-frame-pointer
        )
        message(STATUS "Sanitizer: ThreadSanitizer ON")
    endif()

    if(ENABLE_COVERAGE)
        list(APPEND FLAGS
            -fprofile-instr-generate
            -fcoverage-mapping
        )
        message(STATUS "Coverage: LLVM source-based coverage ON")
        message(STATUS "  After running: llvm-profdata merge -sparse *.profraw -o default.profdata")
        message(STATUS "  Then: llvm-cov show <binary> -instr-profile=default.profdata -format=html")
    endif()

    if(ENABLE_FUZZING)
        # fuzzer-no-link: adds SanitizerCoverage instrumentation WITHOUT linking
        # the libFuzzer engine. The engine is linked per-target in FuzzTargets.cmake.
        # This ensures the main hardening_lib is instrumented but not broken for
        # non-fuzzer builds that link against it.
        list(APPEND FLAGS
            -fsanitize=fuzzer-no-link
        )
        message(STATUS "Fuzzing: libFuzzer instrumentation (no-link mode for library) ON")
    endif()

    if(FLAGS)
        add_compile_options(${FLAGS})
        add_link_options(${FLAGS})
    endif()
endfunction()
