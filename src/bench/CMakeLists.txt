# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit

# The measurement toolkit, shared with contrib/bench/xkcp.
add_library(flowcoin_bench_util STATIC bench.cpp)
target_include_directories(flowcoin_bench_util PUBLIC ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(flowcoin_bench_util PRIVATE flowcoin_warnings)

add_executable(bench_flowcoin bench_flowcoin.cpp)
target_link_libraries(bench_flowcoin PRIVATE
  flowcoin_bench_util flowcoin_chainstate flowcoin_consensus flowcoin_mlkem flowcoin_node flowcoin_slhdsa flowcoin_util
  flowcoin_crypto flowcoin_warnings)
