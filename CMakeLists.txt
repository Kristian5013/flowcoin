# FlowCoin — CMake build; ctest for tests.
cmake_minimum_required(VERSION 3.24)
project(flowcoin CXX C ASM)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
endif()

add_compile_options(-Wall -Wextra)

# Sanitizer build: cmake -B build-asan -DFLOWCOIN_ASAN=ON
option(FLOWCOIN_ASAN "AddressSanitizer + UndefinedSanitizer" OFF)
if(FLOWCOIN_ASAN)
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -g)
    add_link_options(-fsanitize=address,undefined)
endif()

add_library(flowcoin STATIC
    src/main.cpp
    src/keccak.cpp
)
target_include_directories(flowcoin PUBLIC src)

# Per-file -O3 for the workload-critical files (keccak = PoW/hash path).
set_source_files_properties(src/keccak.cpp PROPERTIES COMPILE_OPTIONS "-O3")

enable_testing()

add_executable(test_ledger tests/test_ledger.cpp)
target_link_libraries(test_ledger PRIVATE flowcoin)
add_test(NAME ledger COMMAND test_ledger)

# --- XKCP reference (KAT/bench only; refs/ gitignored, clone per skill) ---

if(EXISTS ${CMAKE_SOURCE_DIR}/refs/xkcp/lib/low/KeccakP-1600/plain-64bits/KeccakP-1600-opt64.c)

    # plain-64bits, lane-complementing, full unrolling (scalar parity column).
    add_library(xkcp_plain_lc STATIC
        refs/xkcp/lib/low/KeccakP-1600/plain-64bits/KeccakP-1600-opt64.c
    )
    target_compile_definitions(xkcp_plain_lc PRIVATE
        KeccakP1600_plain64_useLaneComplementing
    )
    target_include_directories(xkcp_plain_lc PUBLIC
        refs/xkcp/lib/low/KeccakP-1600/plain-64bits
        refs/xkcp/lib/common
        ${CMAKE_SOURCE_DIR}/bench
    )
    target_include_directories(xkcp_plain_lc PRIVATE
        refs/xkcp/lib/low/common
        refs/xkcp/lib/low/KeccakP-1600/common
        refs/xkcp/lib/low/KeccakP-1600/plain-64bits/SnP
    )

    # CRYPTOGAMS AVX2 asm (reference column; not vendored into the product).
    add_library(xkcp_avx2 STATIC
        refs/xkcp/lib/low/KeccakP-1600/AVX2/KeccakP-1600-AVX2.s
    )
    set_target_properties(xkcp_avx2 PROPERTIES LINKER_LANGUAGE C)
    target_include_directories(xkcp_avx2 PUBLIC
        refs/xkcp/lib/low/KeccakP-1600/AVX2
        refs/xkcp/lib/common
    )

    # times4 AVX2 (4-state parallel; reference column for our batch4).
    add_library(xkcp_times4 STATIC
        refs/xkcp/lib/low/KeccakP-1600-times4/AVX2/KeccakP-1600-times4-AVX2.c
    )
    target_compile_options(xkcp_times4 PRIVATE -mavx2)
    target_include_directories(xkcp_times4 PUBLIC
        refs/xkcp/lib/low/KeccakP-1600-times4/AVX2
        refs/xkcp/lib/low/KeccakP-1600-times4/AVX2/SnP
        refs/xkcp/lib/low/KeccakP-1600/common
        refs/xkcp/lib/common
        refs/xkcp/lib/low/common
        ${CMAKE_SOURCE_DIR}/bench
    )

    add_executable(test_keccak tests/test_keccak.cpp)
    target_link_libraries(test_keccak PRIVATE flowcoin xkcp_plain_lc)
    add_test(NAME keccak COMMAND test_keccak)

    # Bench: run manually (not ctest).
    add_executable(bench_keccak bench/keccak_cmp.cpp)
    target_link_libraries(bench_keccak PRIVATE flowcoin xkcp_plain_lc xkcp_avx2 xkcp_times4)

else()
    message(STATUS "refs/xkcp absent — skipping test_keccak/bench_keccak; "
        "clone: git clone --depth 1 https://github.com/XKCP/XKCP refs/xkcp")
endif()