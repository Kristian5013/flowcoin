# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit

# The cryptography: Keccak, SHA-3, ChaCha20-Poly1305, SLH-DSA and ML-KEM.
add_subdirectory(crypto)

# LevelDB, Bitcoin Core's vendored copy pinned in src/leveldb (SPEC, section
# 4). Its own CMake builds the leveldb library; FlowCoin turns off its tests,
# benchmarks and install, and its storage goes through the dbwrapper below.
set(LEVELDB_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(LEVELDB_BUILD_BENCHMARKS OFF CACHE BOOL "" FORCE)
set(LEVELDB_INSTALL OFF CACHE BOOL "" FORCE)
# The storage format must not depend on what the build machine happens to
# have: no snappy (the dbwrapper sets kNoCompression, as Bitcoin Core does),
# and no system crc32c or tcmalloc.
set(HAVE_SNAPPY OFF CACHE BOOL "" FORCE)
set(HAVE_CRC32C OFF CACHE BOOL "" FORCE)
set(HAVE_TCMALLOC OFF CACHE BOOL "" FORCE)
add_subdirectory(leveldb)
# LevelDB's own CMake builds with -fno-rtti, but the sanitizers' vptr check
# needs typeinfo for leveldb::DB and leveldb::Iterator to link, and Bitcoin
# Core builds its LevelDB with RTTI too.
target_compile_options(leveldb PRIVATE -frtti)

# The RNG (random.h), uint256, the bech32 codec, string helpers, the mutexes
# of sync.h, the node's clock (util/time.h), and files: the file stream of
# streams.h and the flat files the blocks are stored in (flatfile.h), with
# util/fs_helpers.h. The other serialization headers (serialize.h, hash.h)
# need no sources.
add_library(flowcoin_util STATIC
  bech32.cpp
  flatfile.cpp
  random.cpp
  randomenv.cpp
  streams.cpp
  sync.cpp
  uint256.cpp
  util/fs_helpers.cpp
  util/strencodings.cpp
  util/time.cpp
)
target_include_directories(flowcoin_util PUBLIC ${PROJECT_SOURCE_DIR}/src ${PROJECT_BINARY_DIR}/src)
target_link_libraries(flowcoin_util PUBLIC flowcoin_crypto Threads::Threads PRIVATE flowcoin_warnings)

# Transactions and blocks (primitives/), the rules they must follow alone
# (consensus/), the block index (chain.h), the witnesses that spend outputs
# and the addresses that name them (script/), proof of work and the
# difficulty adjustment with their 256-bit arithmetic, and the parameters of
# each chain (kernel/chainparams.cpp).
add_library(flowcoin_consensus STATIC
  arith_uint256.cpp
  chain.cpp
  consensus/block_check.cpp
  consensus/merkle.cpp
  consensus/tx_check.cpp
  kernel/chainparams.cpp
  pow.cpp
  primitives/block.cpp
  primitives/transaction.cpp
  script/address.cpp
  script/witness.cpp
)
target_include_directories(flowcoin_consensus PUBLIC ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(flowcoin_consensus PUBLIC flowcoin_util flowcoin_crypto PRIVATE flowcoin_slhdsa flowcoin_warnings)

# The dbwrapper (dbwrapper.h): batched writes and iterators over LevelDB, the
# storage of the block index, the UTXO set and the coins (SPEC, section 4).
add_library(flowcoin_db STATIC
  dbwrapper.cpp
)
target_include_directories(flowcoin_db PUBLIC ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(flowcoin_db PUBLIC leveldb flowcoin_util PRIVATE flowcoin_warnings)

# The chainstate (SPEC, section 4): the views of the UTXO set, the cache over
# them and the coins database beneath, with the checks of a transaction's
# inputs (consensus/tx_verify.cpp), which Bitcoin Core keeps next to its
# coins too.
add_library(flowcoin_chainstate STATIC
  coins.cpp
  consensus/tx_verify.cpp
  txdb.cpp
)
target_include_directories(flowcoin_chainstate PUBLIC ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(flowcoin_chainstate PUBLIC flowcoin_consensus flowcoin_db flowcoin_util PRIVATE flowcoin_warnings)

# The node: the block files, their records and their key, the block index
# database, and the loading of the chainstate when the node starts (node/,
# SPEC, section 4); and validation, after Bitcoin Core's validation.cpp: the
# rules a block must follow given the chain it extends, the subsidy,
# connecting blocks to the UTXO set and taking them back off, and the
# chainstate, guarded by cs_main (kernel/cs_main.h).
add_library(flowcoin_node STATIC
  kernel/cs_main.cpp
  node/blockstorage.cpp
  node/chainstate.cpp
  validation.cpp
)
target_include_directories(flowcoin_node PUBLIC ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(flowcoin_node PUBLIC flowcoin_chainstate flowcoin_consensus flowcoin_db flowcoin_util
  PRIVATE flowcoin_warnings)

# The P2P network (SPEC, section 5): the address types the addrman and the peer
# messages are built on (netaddress), the address manager that decides whom to
# connect to (addrman), and the BIP-324 transport under a peer connection — the
# The network layer: the BIP 324 transport, the address types, the address
# manager, and the message framing — as Bitcoin Core's net/ files do.
add_library(flowcoin_net STATIC
  addrman.cpp
  bip324.cpp
  net.cpp
  netaddress.cpp
  protocol.cpp
)
target_include_directories(flowcoin_net PUBLIC ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(flowcoin_net PUBLIC flowcoin_util flowcoin_crypto PRIVATE flowcoin_warnings)

if(FLOWCOIN_BUILD_TESTS)
  add_subdirectory(test)
endif()
if(FLOWCOIN_BUILD_BENCH)
  add_subdirectory(bench)
endif()
