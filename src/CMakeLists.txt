# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit

# The cryptography: Keccak, SHA-3, ChaCha20-Poly1305, SLH-DSA and ML-KEM.
add_subdirectory(crypto)

# The RNG (random.h), uint256, the bech32 codec and string helpers. The
# serialization headers (serialize.h, streams.h, hash.h) need no sources.
add_library(flowcoin_util STATIC
  bech32.cpp
  random.cpp
  randomenv.cpp
  uint256.cpp
  util/strencodings.cpp
)
target_include_directories(flowcoin_util PUBLIC ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(flowcoin_util PUBLIC flowcoin_crypto Threads::Threads PRIVATE flowcoin_warnings)

# Transactions and blocks (primitives/), the rules they must follow alone
# (consensus/) and given the chain (validation.cpp, with the block index of
# chain.h), the witnesses that spend outputs and the addresses that name them
# (script/), proof of work and the difficulty adjustment with their 256-bit
# arithmetic, and the parameters of each chain (kernel/chainparams.cpp).
add_library(flowcoin_consensus STATIC
  arith_uint256.cpp
  chain.cpp
  consensus/block_check.cpp
  consensus/merkle.cpp
  consensus/tx_check.cpp
  consensus/tx_verify.cpp
  kernel/chainparams.cpp
  pow.cpp
  primitives/block.cpp
  primitives/transaction.cpp
  script/address.cpp
  script/witness.cpp
  validation.cpp
)
target_include_directories(flowcoin_consensus PUBLIC ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(flowcoin_consensus PUBLIC flowcoin_util flowcoin_crypto PRIVATE flowcoin_slhdsa flowcoin_warnings)

if(FLOWCOIN_BUILD_TESTS)
  add_subdirectory(test)
endif()
if(FLOWCOIN_BUILD_BENCH)
  add_subdirectory(bench)
endif()
