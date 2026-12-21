# Everything that is not the product: tests, their known answers and
# benchmarks.

set(test_sources
  main.c
  check.c
  bytes_tests.c
  cpu_tests.c
  keccak_tests.c
  slhdsa_tests.c
  slhdsa_parts_tests.c
)

# The tests look at what a function leaves on its stack by running it on a
# thread, whose stack they provide.
find_package(Threads REQUIRED)

# The tests run against the core as it is built for use, and against the
# core built as a single translation unit.
add_executable(test_flowcoin ${test_sources})
target_link_libraries(test_flowcoin PRIVATE flowcoin_core Threads::Threads)
add_test(NAME flowcoin COMMAND test_flowcoin)

add_executable(test_flowcoin_onefile ${test_sources})
target_link_libraries(test_flowcoin_onefile PRIVATE flowcoin_core_onefile Threads::Threads)
add_test(NAME flowcoin_onefile COMMAND test_flowcoin_onefile)

add_executable(bench_flowcoin
  bench.c
  keccak_bench.c
  slhdsa_bench.c
)
target_link_libraries(bench_flowcoin PRIVATE flowcoin_core)
