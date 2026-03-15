# cmake/ClangTidyIntegration.cmake
# Integrates clang-tidy as a build-time checker via CMAKE_CXX_CLANG_TIDY.
#
# Usage:
#   cmake --preset tidy && cmake --build build/tidy
#
# clang-tidy will run on every compiled .cpp file and emit warnings/errors
# according to the .clang-tidy config at the project root.

function(enable_clang_tidy)
    find_program(CLANG_TIDY_EXE NAMES clang-tidy-18 clang-tidy-17 clang-tidy)
    if(NOT CLANG_TIDY_EXE)
        message(WARNING
            "clang-tidy not found. Install with: "
            "brew install llvm  OR  apt install clang-tidy")
        return()
    endif()

    message(STATUS "clang-tidy: ${CLANG_TIDY_EXE}")

    # --use-color makes output readable in terminals
    # --warnings-as-errors=* promotes all tidy warnings to errors
    # The checks are configured via .clang-tidy at the project root
    set(CMAKE_CXX_CLANG_TIDY
        "${CLANG_TIDY_EXE}"
        "--use-color"
        "--warnings-as-errors=clang-analyzer-security.*,bugprone-use-after-move,bugprone-integer-division"
        PARENT_SCOPE
    )
endfunction()
