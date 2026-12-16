# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit

# Keccak-f[1600] with its back ends, SHA-3, SHAKE and cSHAKE, HMAC-SHA3,
# PBKDF2, ChaCha20, Poly1305 and the AEAD built from them, and SipHash.
add_library(flowcoin_crypto STATIC
  chacha20.cpp
  chacha20poly1305.cpp
  cleanse.cpp
  cpu_features.cpp
  hmac_sha3.cpp
  keccak.cpp
  poly1305.cpp
  sha3.cpp
  siphash.cpp
)
target_include_directories(flowcoin_crypto PUBLIC ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(flowcoin_crypto PRIVATE flowcoin_warnings)

# x86-64 SIMD back ends. Each one is its own object library so that its
# instruction-set flags apply to exactly that translation unit; the runtime
# dispatchers (keccak.cpp, chacha20.cpp, poly1305.cpp) only call them on
# CPUs that support them.
if(FLOWCOIN_X86_64)
  set(simd_definitions
    FLOWCOIN_KECCAK_HAVE_BMI2 FLOWCOIN_KECCAK_HAVE_AVX2 FLOWCOIN_KECCAK_HAVE_AVX512
    FLOWCOIN_CHACHA20_HAVE_AVX2 FLOWCOIN_POLY1305_HAVE_AVX2)

  function(add_simd_object name source)
    add_library(${name} OBJECT ${source})
    target_include_directories(${name} PRIVATE ${PROJECT_SOURCE_DIR}/src)
    target_compile_definitions(${name} PRIVATE ${simd_definitions})
    target_compile_options(${name} PRIVATE ${ARGN})
    target_link_libraries(${name} PRIVATE flowcoin_warnings)
    target_sources(flowcoin_crypto PRIVATE $<TARGET_OBJECTS:${name}>)
  endfunction()

  add_simd_object(flowcoin_crypto_bmi2 keccak_bmi2.cpp -mbmi -mbmi2)
  add_simd_object(flowcoin_crypto_avx2 keccak_avx2.cpp -mavx2)
  add_simd_object(flowcoin_crypto_avx512 keccak_avx512.cpp -mavx512f -mavx512vl)
  add_simd_object(flowcoin_chacha20_avx2 chacha20_avx2.cpp -mavx2)
  add_simd_object(flowcoin_poly1305_avx2 poly1305_avx2.cpp -mavx2)

  target_compile_definitions(flowcoin_crypto PUBLIC ${simd_definitions})
endif()

# Each scheme is a library of its own, split by the sections of its standard.
add_subdirectory(slhdsa)
add_subdirectory(mlkem)
