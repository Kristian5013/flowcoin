# The flowcoin_core library lists every source file explicitly; there is
# no globbing, so a new file is never silently left out of the build.
# The node executable is added only when there is a node to run.
add_library(flowcoin_core STATIC
    crypto/keccak.c
    crypto/keccak_avx2.c
)
target_include_directories(flowcoin_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR})

# The AVX2 backend only uses vector instructions under runtime dispatch.
# Compile that translation unit for AVX2 on x86-64; other files stay
# baseline so the scalar fallback runs everywhere.
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$")
    set_source_files_properties(crypto/keccak_avx2.c PROPERTIES
        COMPILE_OPTIONS "-mavx2")
endif()
