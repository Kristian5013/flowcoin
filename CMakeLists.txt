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

# Release builds keep their assertions, as Bitcoin Core does: they check
# invariants that consensus and memory safety rely on. CMake's Release
# flags define NDEBUG, which would compile them out; take it out.
string(REGEX REPLACE "(^| )-DNDEBUG( |$)" " " CMAKE_CXX_FLAGS_RELEASE "${CMAKE_CXX_FLAGS_RELEASE}")

option(FLOWCOIN_BUILD_TESTS "Build the unit tests" ON)
option(FLOWCOIN_BUILD_BENCH "Build the benchmarks" ON)
option(FLOWCOIN_WERROR "Treat compiler warnings as errors" OFF)
option(FLOWCOIN_CT_VALGRIND "Mark secrets for valgrind and run the constant-time tests under it" OFF)

if(NOT CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  message(FATAL_ERROR "FlowCoin currently supports GCC and Clang only.")
endif()

find_package(Threads REQUIRED)

# Constant-time check (see src/crypto/ct.h): the secret-marking hooks become
# valgrind client requests, and ctest runs the constant_time tests under
# valgrind's memcheck. Use an optimized build; that is the code that ships.
if(FLOWCOIN_CT_VALGRIND)
  find_path(VALGRIND_INCLUDE_DIR valgrind/memcheck.h REQUIRED)
  find_program(VALGRIND_EXECUTABLE valgrind REQUIRED)
  add_compile_definitions(FLOWCOIN_CT_VALGRIND)
  include_directories(SYSTEM ${VALGRIND_INCLUDE_DIR})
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
  src/crypto/chacha20.cpp
  src/crypto/chacha20poly1305.cpp
  src/crypto/cleanse.cpp
  src/crypto/cpu_features.cpp
  src/crypto/hmac_sha3.cpp
  src/crypto/keccak.cpp
  src/crypto/poly1305.cpp
  src/crypto/sha3.cpp
)
target_include_directories(flowcoin_crypto PUBLIC ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(flowcoin_crypto PRIVATE flowcoin_warnings)

# x86-64 SIMD back ends. Each one is its own object library so that its
# instruction-set flags apply to exactly that translation unit; the runtime
# dispatchers (keccak.cpp, chacha20.cpp, poly1305.cpp) only call them on
# CPUs that support them.
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$")
  set(FLOWCOIN_X86_64 ON)
  set(FLOWCOIN_CRYPTO_SIMD_DEFINITIONS
    FLOWCOIN_KECCAK_HAVE_BMI2 FLOWCOIN_KECCAK_HAVE_AVX2 FLOWCOIN_KECCAK_HAVE_AVX512
    FLOWCOIN_CHACHA20_HAVE_AVX2 FLOWCOIN_POLY1305_HAVE_AVX2)

  function(flowcoin_simd_object name source)
    add_library(${name} OBJECT ${source})
    target_include_directories(${name} PRIVATE ${PROJECT_SOURCE_DIR}/src)
    target_compile_definitions(${name} PRIVATE ${FLOWCOIN_CRYPTO_SIMD_DEFINITIONS})
    target_compile_options(${name} PRIVATE ${ARGN})
    target_link_libraries(${name} PRIVATE flowcoin_warnings)
    target_sources(flowcoin_crypto PRIVATE $<TARGET_OBJECTS:${name}>)
  endfunction()

  flowcoin_simd_object(flowcoin_crypto_bmi2 src/crypto/keccak_bmi2.cpp -mbmi -mbmi2)
  flowcoin_simd_object(flowcoin_crypto_avx2 src/crypto/keccak_avx2.cpp -mavx2)
  flowcoin_simd_object(flowcoin_crypto_avx512 src/crypto/keccak_avx512.cpp -mavx512f -mavx512vl)
  flowcoin_simd_object(flowcoin_chacha20_avx2 src/crypto/chacha20_avx2.cpp -mavx2)
  flowcoin_simd_object(flowcoin_poly1305_avx2 src/crypto/poly1305_avx2.cpp -mavx2)

  target_compile_definitions(flowcoin_crypto PUBLIC ${FLOWCOIN_CRYPTO_SIMD_DEFINITIONS})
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
# ML-KEM key-encapsulation library (FIPS 203), on top of the Keccak back ends
# ---------------------------------------------------------------------------

add_library(flowcoin_mlkem STATIC
  src/crypto/mlkem/backend.cpp
  src/crypto/mlkem/encoding.cpp
  src/crypto/mlkem/kpke.cpp
  src/crypto/mlkem/mlkem.cpp
  src/crypto/mlkem/ntt.cpp
  src/crypto/mlkem/sampling.cpp
)
target_include_directories(flowcoin_mlkem PUBLIC ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(flowcoin_mlkem PUBLIC flowcoin_crypto PRIVATE flowcoin_warnings)

# The AVX2 kernels, in an object library of their own so that -mavx2
# applies to exactly these files; backend.cpp selects them only on CPUs
# with AVX2.
if(FLOWCOIN_X86_64)
  add_library(flowcoin_mlkem_avx2 OBJECT
    src/crypto/mlkem/encoding_avx2.cpp
    src/crypto/mlkem/ntt_avx2.cpp
    src/crypto/mlkem/sampling_avx2.cpp
  )
  target_include_directories(flowcoin_mlkem_avx2 PRIVATE ${PROJECT_SOURCE_DIR}/src)
  target_compile_definitions(flowcoin_mlkem_avx2 PRIVATE FLOWCOIN_MLKEM_HAVE_AVX2)
  target_compile_options(flowcoin_mlkem_avx2 PRIVATE -mavx2)
  target_link_libraries(flowcoin_mlkem_avx2 PRIVATE flowcoin_warnings)
  target_sources(flowcoin_mlkem PRIVATE $<TARGET_OBJECTS:flowcoin_mlkem_avx2>)
  target_compile_definitions(flowcoin_mlkem PRIVATE FLOWCOIN_MLKEM_HAVE_AVX2)
endif()

# ---------------------------------------------------------------------------
# Utility library: the RNG (random.h), uint256 and string helpers. The
# serialization headers (serialize.h, streams.h, hash.h) need no sources.
# ---------------------------------------------------------------------------

add_library(flowcoin_util STATIC
  src/random.cpp
  src/randomenv.cpp
  src/uint256.cpp
  src/util/strencodings.cpp
)
target_include_directories(flowcoin_util PUBLIC ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(flowcoin_util PUBLIC flowcoin_crypto Threads::Threads PRIVATE flowcoin_warnings)

# ---------------------------------------------------------------------------
# Consensus library: transactions and blocks (src/primitives), the rules
# they must follow (src/consensus), and proof of work with its 256-bit
# arithmetic.
# ---------------------------------------------------------------------------

add_library(flowcoin_consensus STATIC
  src/arith_uint256.cpp
  src/consensus/block_check.cpp
  src/consensus/merkle.cpp
  src/consensus/tx_check.cpp
  src/pow.cpp
  src/primitives/block.cpp
  src/primitives/transaction.cpp
)
target_include_directories(flowcoin_consensus PUBLIC ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(flowcoin_consensus PUBLIC flowcoin_util flowcoin_crypto PRIVATE flowcoin_warnings)

# ---------------------------------------------------------------------------
# Unit tests
# ---------------------------------------------------------------------------

if(FLOWCOIN_BUILD_TESTS)
  enable_testing()

  add_executable(test_flowcoin
    src/test/main.cpp
    src/test/arith_uint256_tests.cpp
    src/test/block_tests.cpp
    src/test/constant_time_tests.cpp
    src/test/crypto_chacha20_tests.cpp
    src/test/crypto_chacha20poly1305_tests.cpp
    src/test/crypto_hmac_sha3_tests.cpp
    src/test/crypto_keccak_tests.cpp
    src/test/crypto_mlkem_internal_tests.cpp
    src/test/crypto_mlkem_tests.cpp
    src/test/crypto_poly1305_tests.cpp
    src/test/crypto_sha3_tests.cpp
    src/test/crypto_slhdsa_internal_tests.cpp
    src/test/crypto_slhdsa_tests.cpp
    src/test/merkle_tests.cpp
    src/test/pow_tests.cpp
    src/test/random_tests.cpp
    src/test/serialize_tests.cpp
    src/test/transaction_tests.cpp
    src/test/uint256_tests.cpp
  )
  target_link_libraries(test_flowcoin PRIVATE
    flowcoin_consensus flowcoin_mlkem flowcoin_slhdsa flowcoin_crypto flowcoin_util flowcoin_warnings)

  # Test data files are compiled into the binary: src/test/data/NAME.EXT
  # becomes the header <test/data/NAME.h>, which defines
  # flow::test::data::NAME, a std::span over the file's bytes.
  foreach(data_file IN ITEMS arith_uint256_vectors.txt bip324_packets.txt hmac_sha3_acvp.txt mlkem768_acvp.txt)
    cmake_path(GET data_file STEM data_name)
    set(data_header ${CMAKE_CURRENT_BINARY_DIR}/src/test/data/${data_name}.h)
    add_custom_command(
      OUTPUT ${data_header}
      COMMAND ${CMAKE_COMMAND}
        -DSOURCE_PATH=${PROJECT_SOURCE_DIR}/src/test/data/${data_file}
        -DHEADER_PATH=${data_header}
        -DNAME=${data_name}
        -P ${PROJECT_SOURCE_DIR}/cmake/script/EmbedFile.cmake
      DEPENDS ${PROJECT_SOURCE_DIR}/src/test/data/${data_file} ${PROJECT_SOURCE_DIR}/cmake/script/EmbedFile.cmake
      COMMENT "Embedding test data ${data_file}"
      VERBATIM
    )
    target_sources(test_flowcoin PRIVATE ${data_header})
  endforeach()
  target_include_directories(test_flowcoin PRIVATE ${CMAKE_CURRENT_BINARY_DIR}/src)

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
  if(FLOWCOIN_CT_VALGRIND)
    add_test(NAME constant_time
      COMMAND ${VALGRIND_EXECUTABLE} --error-exitcode=1 --track-origins=yes
              $<TARGET_FILE:test_flowcoin> constant_time/)
  endif()
endif()

# ---------------------------------------------------------------------------
# Benchmarks
# ---------------------------------------------------------------------------

if(FLOWCOIN_BUILD_BENCH)
  add_library(flowcoin_bench_util STATIC src/bench/bench.cpp)
  target_include_directories(flowcoin_bench_util PUBLIC ${PROJECT_SOURCE_DIR}/src)
  target_link_libraries(flowcoin_bench_util PRIVATE flowcoin_warnings)

  add_executable(bench_flowcoin src/bench/bench_flowcoin.cpp)
  target_link_libraries(bench_flowcoin PRIVATE
    flowcoin_bench_util flowcoin_consensus flowcoin_mlkem flowcoin_slhdsa flowcoin_util flowcoin_crypto
    flowcoin_warnings)
endif()
