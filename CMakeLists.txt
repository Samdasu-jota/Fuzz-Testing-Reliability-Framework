cmake_minimum_required(VERSION 3.25)
project(SpeechGuardHardening
    VERSION 1.0.0
    DESCRIPTION "C++ Fuzzing and Resilience Framework for Speech AI Pipeline"
    LANGUAGES CXX
)

# C++20 required for std::span, concepts, ranges
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Export compile_commands.json for clang-tidy and IDE tooling
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Module path
list(APPEND CMAKE_MODULE_PATH "${CMAKE_SOURCE_DIR}/cmake")

# ---------------------------------------------------------------------------
# Build options
# ---------------------------------------------------------------------------
option(ENABLE_FUZZING     "Build libFuzzer fuzz targets (requires Clang)"    OFF)
option(ENABLE_ASAN        "Enable AddressSanitizer"                          OFF)
option(ENABLE_UBSAN       "Enable UndefinedBehaviorSanitizer"                OFF)
option(ENABLE_MSAN        "Enable MemorySanitizer (incompatible with ASan)"  OFF)
option(ENABLE_TSAN        "Enable ThreadSanitizer"                           OFF)
option(ENABLE_COVERAGE    "Enable LLVM source-based coverage"                OFF)
option(ENABLE_CLANG_TIDY  "Run clang-tidy during compilation"               OFF)

# ---------------------------------------------------------------------------
# Load cmake helpers
# ---------------------------------------------------------------------------
include(CompilerWarnings)
include(SanitizerPresets)
include(ClangTidyIntegration)
include(FuzzTargets)

# ---------------------------------------------------------------------------
# Third-party dependencies (FetchContent — not committed)
# ---------------------------------------------------------------------------
include(FetchContent)

FetchContent_Declare(
    nlohmann_json
    GIT_REPOSITORY https://github.com/nlohmann/json.git
    GIT_TAG        v3.11.3
    GIT_SHALLOW    TRUE
)

FetchContent_Declare(
    googletest
    GIT_REPOSITORY https://github.com/google/googletest.git
    GIT_TAG        v1.14.0
    GIT_SHALLOW    TRUE
)

FetchContent_Declare(
    utfcpp
    GIT_REPOSITORY https://github.com/nemtrif/utfcpp.git
    GIT_TAG        v4.0.4
    GIT_SHALLOW    TRUE
)

# Prevent GTest from overriding our compiler/linker settings on Windows
set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)

FetchContent_MakeAvailable(nlohmann_json googletest utfcpp)

# ---------------------------------------------------------------------------
# Apply build-wide instrumentation
# ---------------------------------------------------------------------------
apply_sanitizer_flags()
apply_compiler_warnings()

if(ENABLE_CLANG_TIDY)
    enable_clang_tidy()
endif()

# ---------------------------------------------------------------------------
# Main hardening library
# ---------------------------------------------------------------------------
add_subdirectory(src)

# ---------------------------------------------------------------------------
# Unit tests (GoogleTest)
# ---------------------------------------------------------------------------
enable_testing()
add_subdirectory(tests)

# ---------------------------------------------------------------------------
# Fuzzing targets (only when ENABLE_FUZZING=ON with Clang)
# ---------------------------------------------------------------------------
if(ENABLE_FUZZING)
    if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
        message(FATAL_ERROR
            "libFuzzer requires Clang. "
            "Pass -DCMAKE_CXX_COMPILER=clang++ or use the 'fuzzer' preset.")
    endif()
    add_subdirectory(fuzz)
endif()
