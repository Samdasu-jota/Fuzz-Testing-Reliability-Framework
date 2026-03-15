# cmake/CompilerWarnings.cmake
# Apply a hardened warning set across all targets.

function(apply_compiler_warnings)
    # These flags are added to the global compile options so every target
    # (library, tests, fuzz targets) inherits them without repetition.
    add_compile_options(
        -Wall
        -Wextra
        -Wpedantic
        -Wshadow
        -Wconversion
        -Wsign-conversion
        -Wnull-dereference
        -Wdouble-promotion
        -Wformat=2
        -Wimplicit-fallthrough
        -Wno-unused-parameter     # Too noisy in fuzz harnesses
    )

    # Clang-specific extras
    if(CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
        add_compile_options(
            -Wno-gnu-zero-variadic-macro-arguments
        )
    endif()

    message(STATUS "Compiler warnings: hardened set applied")
endfunction()
