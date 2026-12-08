# FlowCoin — CMake build; ctest for tests.
cmake_minimum_required(VERSION 3.24)
project(flowcoin CXX C ASM)

# Export compile_commands.json for the editor (clangd / VS Code IntelliSense).
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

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
    # -fno-sanitize=vptr: LevelDB's abstract leveldb::DB typeinfo is not emitted
    # by the vendored lib (db_impl.cc.o carries the vtable + destructor only,
    # 0 _ZTI), so ubsan's vptr check on a DB* would leave an undefined typeinfo
    # reference at link time. The vptr check is minor — drop it.
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -g
                        -fno-sanitize=vptr)
    add_link_options(-fsanitize=address,undefined)
endif()

add_library(flowcoin STATIC
    src/main.cpp
    src/keccak.cpp
    src/net.cpp
    src/db.cpp
    src/wallet.cpp
    src/script.cpp
    src/rpc.cpp
    src/slh-dsa-shake-128s/slhdsa.cpp
    src/slh-dsa-shake-128s/slhdsa_hash.cpp
    src/slh-dsa-shake-128s/slhdsa_wots.cpp
    src/slh-dsa-shake-128s/slhdsa_xmss.cpp
    src/slh-dsa-shake-128s/slhdsa_ht.cpp
    src/slh-dsa-shake-128s/slhdsa_fors.cpp
    src/ml-kem-768/mlkem.cpp
    src/ml-kem-768/mlkem_reduce.cpp
    src/ml-kem-768/mlkem_ntt.cpp
    src/ml-kem-768/mlkem_poly.cpp
    src/ml-kem-768/mlkem_polyvec.cpp
    src/ml-kem-768/mlkem_cbd.cpp
    src/ml-kem-768/mlkem_symmetric_shake.cpp
    src/ml-kem-768/mlkem_indcpa.cpp
    src/ml-kem-768/mlkem_verify.cpp
)
target_include_directories(flowcoin PUBLIC src)

# Per-file -O3 for the workload-critical files (keccak = PoW/hash path;
# slhdsa_hash/slhdsa_wots = signature path; mlkem_ntt/mlkem_poly = lattice
# crypto; net = node/P2P path).
set_source_files_properties(src/keccak.cpp src/net.cpp
    src/slh-dsa-shake-128s/slhdsa_hash.cpp src/slh-dsa-shake-128s/slhdsa_wots.cpp
    src/ml-kem-768/mlkem_ntt.cpp src/ml-kem-768/mlkem_poly.cpp
    PROPERTIES COMPILE_OPTIONS "-O3")

# --- LevelDB (vendored in src/ like Bitcoin Core — the db backend; gitignored) ---
#     clone: git clone --depth 1 https://github.com/google/leveldb src/leveldb
if(EXISTS ${CMAKE_SOURCE_DIR}/src/leveldb/CMakeLists.txt)
    set(LEVELDB_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    set(LEVELDB_BUILD_BENCHMARKS OFF CACHE BOOL "" FORCE)
    set(LEVELDB_INSTALL OFF CACHE BOOL "" FORCE)
    add_subdirectory(src/leveldb)
    target_link_libraries(flowcoin PUBLIC leveldb)
    target_compile_definitions(flowcoin PUBLIC FLOWCOIN_HAVE_LEVELDB)
else()
    message(STATUS "src/leveldb absent — db falls back to the snapshot; "
        "clone: git clone --depth 1 https://github.com/google/leveldb src/leveldb")
endif()

enable_testing()

add_executable(test_ledger tests/test_ledger.cpp)
target_link_libraries(test_ledger PRIVATE flowcoin)
add_test(NAME ledger COMMAND test_ledger)

add_executable(test_node tests/test_node.cpp)
target_link_libraries(test_node PRIVATE flowcoin)
add_test(NAME node COMMAND test_node)

add_executable(test_net tests/test_net.cpp)
target_link_libraries(test_net PRIVATE flowcoin)
add_test(NAME net COMMAND test_net)

add_executable(test_db tests/test_db.cpp)
target_link_libraries(test_db PRIVATE flowcoin)
if(TARGET leveldb)
    target_link_libraries(test_db PRIVATE leveldb)
endif()
add_test(NAME db COMMAND test_db)

add_executable(test_wallet tests/test_wallet.cpp)
target_link_libraries(test_wallet PRIVATE flowcoin)
if(TARGET leveldb)
    target_link_libraries(test_wallet PRIVATE leveldb)
endif()
add_test(NAME wallet COMMAND test_wallet)

add_executable(test_script tests/test_script.cpp)
target_link_libraries(test_script PRIVATE flowcoin)
add_test(NAME script COMMAND test_script)

add_executable(test_rpc tests/test_rpc.cpp)
target_link_libraries(test_rpc PRIVATE flowcoin)
add_test(NAME rpc COMMAND test_rpc)

# CLI harness (tools/ — the user surface, not the node). Not ctest.
add_executable(flc tools/flc.cpp)
target_link_libraries(flc PRIVATE flowcoin)

add_executable(test_slhdsa tests/test_slhdsa.cpp)
target_link_libraries(test_slhdsa PRIVATE flowcoin)
add_test(NAME slhdsa COMMAND test_slhdsa)

add_executable(test_mlkem tests/test_mlkem.cpp)
target_link_libraries(test_mlkem PRIVATE flowcoin)
add_test(NAME mlkem COMMAND test_mlkem)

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

# --- slhdsasa-c reference (cross-check + bench only; refs/ gitignored) ---

if(EXISTS ${CMAKE_SOURCE_DIR}/refs/slhdsasa-c/slh_dsa.c)

    add_library(slhdsasa_ref STATIC
        refs/slhdsasa-c/slh_dsa.c
        refs/slhdsasa-c/slh_shake.c
        refs/slhdsasa-c/sha3_api.c
        refs/slhdsasa-c/sha3_f1600.c
    )
    target_include_directories(slhdsasa_ref PUBLIC refs/slhdsasa-c)
    target_compile_definitions(slhdsasa_ref PUBLIC FLOWCOIN_HAVE_SLHDSASA)
    target_link_libraries(test_slhdsa PRIVATE slhdsasa_ref)

    add_executable(bench_slhdsa bench/slhdsa_cmp.cpp)
    target_link_libraries(bench_slhdsa PRIVATE flowcoin slhdsasa_ref)

else()
    message(STATUS "refs/slhdsasa-c absent — test_slhdsa runs KAT/tamper/batch only; "
        "clone: git clone --depth 1 https://github.com/pq-code-package/slhdsasa-c refs/slhdsasa-c")
endif()

# --- PQClean reference (cross-check + bench only; refs/ gitignored) ---

if(EXISTS ${CMAKE_SOURCE_DIR}/refs/pqclean/crypto_kem/ml-kem-768/clean/kem.c)

    add_library(pqclean_ref STATIC
        refs/pqclean/crypto_kem/ml-kem-768/clean/cbd.c
        refs/pqclean/crypto_kem/ml-kem-768/clean/indcpa.c
        refs/pqclean/crypto_kem/ml-kem-768/clean/kem.c
        refs/pqclean/crypto_kem/ml-kem-768/clean/ntt.c
        refs/pqclean/crypto_kem/ml-kem-768/clean/poly.c
        refs/pqclean/crypto_kem/ml-kem-768/clean/polyvec.c
        refs/pqclean/crypto_kem/ml-kem-768/clean/reduce.c
        refs/pqclean/crypto_kem/ml-kem-768/clean/symmetric-shake.c
        refs/pqclean/crypto_kem/ml-kem-768/clean/verify.c
        refs/pqclean/common/fips202.c
        refs/pqclean/common/randombytes.c
    )
    target_include_directories(pqclean_ref PUBLIC
        refs/pqclean/crypto_kem/ml-kem-768/clean
        refs/pqclean/common
    )
    target_compile_definitions(pqclean_ref PUBLIC FLOWCOIN_HAVE_MLKEM)
    target_link_libraries(test_mlkem PRIVATE pqclean_ref)

    add_executable(bench_mlkem bench/mlkem_cmp.cpp)
    target_link_libraries(bench_mlkem PRIVATE flowcoin pqclean_ref)

else()
    message(STATUS "refs/pqclean absent — test_mlkem runs KAT/tamper only; "
        "clone: git clone --depth 1 --filter=blob:none --sparse https://github.com/pqclean/pqclean refs/pqclean "
        "&& cd refs/pqclean && git sparse-checkout set crypto_kem/ml-kem-768 common")
endif()