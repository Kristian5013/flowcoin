# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit

cmake_minimum_required(VERSION 3.25)

project(FlowCoin
  VERSION 0.1.0
  DESCRIPTION "FlowCoin: post-quantum proof-of-work cryptocurrency"
  HOMEPAGE_URL "https://flowcoin.org"
  LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

option(FLOWCOIN_BUILD_TESTS "Build the unit tests" ON)
option(FLOWCOIN_BUILD_BENCH "Build the benchmarks" ON)
option(FLOWCOIN_WERROR "Treat compiler warnings as errors" OFF)

if(NOT CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  message(FATAL_ERROR "FlowCoin currently supports GCC and Clang only.")
endif()

# Warning flags shared by all FlowCoin targets.
add_library(flowcoin_warnings INTERFACE)
target_compile_options(flowcoin_warnings INTERFACE
  -Wall -Wextra -Wpedantic -Wshadow=local -Wformat=2
  $<$<BOOL:${FLOWCOIN_WERROR}>:-Werror>
)

# ---------------------------------------------------------------------------
# Crypto library
# ---------------------------------------------------------------------------

add_library(flowcoin_crypto STATIC
  src/crypto/cleanse.cpp
  src/crypto/cpu_features.cpp
  src/crypto/keccak.cpp
  src/crypto/sha3.cpp
)
target_include_directories(flowcoin_crypto PUBLIC ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(flowcoin_crypto PRIVATE flowcoin_warnings)

# x86-64 SIMD back ends. Each one is its own object library so that its
# instruction-set flags apply to exactly that translation unit; the runtime
# dispatcher in keccak.cpp only calls them on CPUs that support them.
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$")
  set(FLOWCOIN_X86_64 ON)

  function(flowcoin_simd_object name source)
    add_library(${name} OBJECT ${source})
    target_include_directories(${name} PRIVATE ${PROJECT_SOURCE_DIR}/src)
    target_compile_definitions(${name} PRIVATE
      FLOWCOIN_KECCAK_HAVE_BMI2 FLOWCOIN_KECCAK_HAVE_AVX2 FLOWCOIN_KECCAK_HAVE_AVX512)
    target_compile_options(${name} PRIVATE ${ARGN})
    target_link_libraries(${name} PRIVATE flowcoin_warnings)
    target_sources(flowcoin_crypto PRIVATE $<TARGET_OBJECTS:${name}>)
  endfunction()

  flowcoin_simd_object(flowcoin_crypto_bmi2 src/crypto/keccak_bmi2.cpp -mbmi -mbmi2)
  flowcoin_simd_object(flowcoin_crypto_avx2 src/crypto/keccak_avx2.cpp -mavx2)
  flowcoin_simd_object(flowcoin_crypto_avx512 src/crypto/keccak_avx512.cpp -mavx512f -mavx512vl)

  target_compile_definitions(flowcoin_crypto PUBLIC
    FLOWCOIN_KECCAK_HAVE_BMI2 FLOWCOIN_KECCAK_HAVE_AVX2 FLOWCOIN_KECCAK_HAVE_AVX512)
endif()

# ---------------------------------------------------------------------------
# SLH-DSA signature library (FIPS 205), on top of the Keccak back ends
# ---------------------------------------------------------------------------

add_library(flowcoin_slhdsa STATIC
  src/crypto/slhdsa/fors.cpp
  src/crypto/slhdsa/hasher.cpp
  src/crypto/slhdsa/merkle.cpp
  src/crypto/slhdsa/slhdsa.cpp
  src/crypto/slhdsa/wots.cpp
  src/crypto/slhdsa/xmss.cpp
)
target_include_directories(flowcoin_slhdsa PUBLIC ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(flowcoin_slhdsa PUBLIC flowcoin_crypto PRIVATE flowcoin_warnings)

# ---------------------------------------------------------------------------
# Utility library
# ---------------------------------------------------------------------------

add_library(flowcoin_util STATIC
  src/util/strencodings.cpp
)
target_include_directories(flowcoin_util PUBLIC ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(flowcoin_util PRIVATE flowcoin_warnings)

# ---------------------------------------------------------------------------
# Unit tests
# ---------------------------------------------------------------------------

if(FLOWCOIN_BUILD_TESTS)
  enable_testing()

  add_executable(test_flowcoin
    src/test/main.cpp
    src/test/crypto_keccak_tests.cpp
    src/test/crypto_sha3_tests.cpp
    src/test/crypto_slhdsa_internal_tests.cpp
    src/test/crypto_slhdsa_tests.cpp
  )
  target_link_libraries(test_flowcoin PRIVATE flowcoin_slhdsa flowcoin_crypto flowcoin_util flowcoin_warnings)

  if(FLOWCOIN_X86_64)
    # The AVX-512 back end rebuilt with portable stand-ins for its intrinsics
    # (no -mavx512* flags), so its logic is tested on every CPU.
    add_library(flowcoin_keccak_avx512_emulated OBJECT src/crypto/keccak_avx512.cpp)
    target_include_directories(flowcoin_keccak_avx512_emulated PRIVATE ${PROJECT_SOURCE_DIR}/src)
    target_compile_definitions(flowcoin_keccak_avx512_emulated PRIVATE FLOWCOIN_KECCAK_AVX512_EMULATION)
    target_link_libraries(flowcoin_keccak_avx512_emulated PRIVATE flowcoin_warnings)
    target_sources(test_flowcoin PRIVATE $<TARGET_OBJECTS:flowcoin_keccak_avx512_emulated>)
    target_compile_definitions(test_flowcoin PRIVATE FLOWCOIN_TEST_AVX512_EMULATION)
  endif()

  add_test(NAME unit_tests COMMAND test_flowcoin)
endif()

# ---------------------------------------------------------------------------
# Benchmarks
# ---------------------------------------------------------------------------

if(FLOWCOIN_BUILD_BENCH)
  add_library(flowcoin_bench_util STATIC src/bench/bench.cpp)
  target_include_directories(flowcoin_bench_util PUBLIC ${PROJECT_SOURCE_DIR}/src)
  target_link_libraries(flowcoin_bench_util PRIVATE flowcoin_warnings)

  add_executable(bench_flowcoin src/bench/bench_flowcoin.cpp)
  target_link_libraries(bench_flowcoin PRIVATE flowcoin_bench_util flowcoin_slhdsa flowcoin_crypto flowcoin_warnings)
endif()
