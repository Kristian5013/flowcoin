# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit

# SLH-DSA-SHAKE-128s signatures (FIPS 205), on top of the Keccak back ends.
add_library(flowcoin_slhdsa STATIC
  fors.cpp
  hasher.cpp
  merkle.cpp
  slhdsa.cpp
  wots.cpp
  xmss.cpp
)
target_include_directories(flowcoin_slhdsa PUBLIC ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(flowcoin_slhdsa PUBLIC flowcoin_crypto PRIVATE flowcoin_warnings)
