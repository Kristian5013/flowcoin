# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit

add_executable(test_flowcoin
  main.cpp
  address_tests.cpp
  addrman_tests.cpp
  arith_uint256_tests.cpp
  bech32_tests.cpp
  bip324_tests.cpp
  block_tests.cpp
  blockindex_tests.cpp
  blockstorage_tests.cpp
  blocktreedb_tests.cpp
  chain_tests.cpp
  chainparams_tests.cpp
  coin_tests.cpp
  coins_tests.cpp
  constant_time_tests.cpp
  crypto_chacha20_tests.cpp
  crypto_chacha20poly1305_tests.cpp
  crypto_hmac_sha3_tests.cpp
  crypto_keccak_tests.cpp
  crypto_mlkem_internal_tests.cpp
  crypto_mlkem_tests.cpp
  crypto_poly1305_tests.cpp
  crypto_sha3_tests.cpp
  crypto_siphash_tests.cpp
  crypto_slhdsa_internal_tests.cpp
  crypto_slhdsa_tests.cpp
  dbwrapper_tests.cpp
  flatfile_tests.cpp
  merkle_tests.cpp
  net_tests.cpp
  netaddress_tests.cpp
  obfuscation_tests.cpp
  pow_tests.cpp
  protocol_tests.cpp
  random_tests.cpp
  serialize_tests.cpp
  streams_tests.cpp
  strencodings_tests.cpp
  sync_tests.cpp
  transaction_tests.cpp
  txdb_tests.cpp
  uint256_tests.cpp
  undo_tests.cpp
  util_time_tests.cpp
  validation_block_tests.cpp
  validation_chainstate_tests.cpp
  validation_chainstatemanager_tests.cpp
  validation_flush_tests.cpp
  validation_replay_tests.cpp
  validation_tests.cpp
  validation_verifydb_tests.cpp
  witness_tests.cpp
)
target_link_libraries(test_flowcoin PRIVATE
  flowcoin_chainstate flowcoin_node flowcoin_consensus flowcoin_db flowcoin_mlkem flowcoin_slhdsa flowcoin_crypto
  flowcoin_net flowcoin_util flowcoin_warnings)

# Vectors from NIST's ACVP server, the BIPs repository, Bitcoin Cash Node
# and contrib/testgen.
embed_test_data(test_flowcoin
  arith_uint256_vectors.txt
  asert_vectors.txt
  bech32m_vectors.txt
  bip324_packets.txt
  hmac_sha3_acvp.txt
  mlkem768_acvp.txt
)

# The AVX-512 back end again, with portable stand-ins for its intrinsics
# and no -mavx512 flags, so that its logic is tested on every x86-64 CPU.
if(FLOWCOIN_X86_64)
  add_library(flowcoin_keccak_avx512_emulated OBJECT ${PROJECT_SOURCE_DIR}/src/crypto/keccak_avx512.cpp)
  target_include_directories(flowcoin_keccak_avx512_emulated PRIVATE ${PROJECT_SOURCE_DIR}/src)
  target_compile_definitions(flowcoin_keccak_avx512_emulated PRIVATE FLOWCOIN_KECCAK_AVX512_EMULATION)
  target_link_libraries(flowcoin_keccak_avx512_emulated PRIVATE flowcoin_warnings)
  target_sources(test_flowcoin PRIVATE $<TARGET_OBJECTS:flowcoin_keccak_avx512_emulated>)
  target_compile_definitions(test_flowcoin PRIVATE FLOWCOIN_TEST_AVX512_EMULATION)
endif()

add_test_suites(test_flowcoin)

if(FLOWCOIN_CT_VALGRIND)
  add_test(NAME constant_time_valgrind
    COMMAND ${VALGRIND_EXECUTABLE} --error-exitcode=1 --track-origins=yes
            $<TARGET_FILE:test_flowcoin> --run_test=constant_time
  )
endif()
