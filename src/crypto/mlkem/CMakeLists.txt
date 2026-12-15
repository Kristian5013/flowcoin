# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit

# ML-KEM-768 key encapsulation (FIPS 203), on top of the Keccak back ends.
add_library(flowcoin_mlkem STATIC
  backend.cpp
  encoding.cpp
  kpke.cpp
  mlkem.cpp
  ntt.cpp
  sampling.cpp
)
target_include_directories(flowcoin_mlkem PUBLIC ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(flowcoin_mlkem PUBLIC flowcoin_crypto PRIVATE flowcoin_warnings)

# The AVX2 kernels, in an object library of their own so that -mavx2
# applies to exactly these files; backend.cpp selects them only on CPUs
# with AVX2.
if(FLOWCOIN_X86_64)
  add_library(flowcoin_mlkem_avx2 OBJECT
    encoding_avx2.cpp
    ntt_avx2.cpp
    sampling_avx2.cpp
  )
  target_include_directories(flowcoin_mlkem_avx2 PRIVATE ${PROJECT_SOURCE_DIR}/src)
  target_compile_definitions(flowcoin_mlkem_avx2 PRIVATE FLOWCOIN_MLKEM_HAVE_AVX2)
  target_compile_options(flowcoin_mlkem_avx2 PRIVATE -mavx2)
  target_link_libraries(flowcoin_mlkem_avx2 PRIVATE flowcoin_warnings)
  target_sources(flowcoin_mlkem PRIVATE $<TARGET_OBJECTS:flowcoin_mlkem_avx2>)
  target_compile_definitions(flowcoin_mlkem PRIVATE FLOWCOIN_MLKEM_HAVE_AVX2)
endif()
