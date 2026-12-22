# Everything that is not the product: tests, their known answers and
# benchmarks.

set(test_sources
  main.c
  check.c
  bytes_tests.c
  card_tests.c
  card_parts_tests.c
  chachapoly_tests.c
  chachapoly_parts_tests.c
  cpu_tests.c
  keccak_tests.c
  mlkem_tests.c
  mlkem_parts_tests.c
  nvfp4_tests.c
  nvfp4_parts_tests.c
  slhdsa_tests.c
  slhdsa_parts_tests.c
  transport_tests.c
  transport_parts_tests.c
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

# The suites that work with graphics cards once more, with every card taken
# for one that runs programs in SPIR-V, and what computes such programs on
# the processor taken for a card. So these programs run on the cards that
# have programs of another kind as well, and on a machine without a card.
add_test(NAME flowcoin_spirv COMMAND test_flowcoin card nvfp4)
set_tests_properties(flowcoin_spirv PROPERTIES ENVIRONMENT "FLOWCOIN_CARD_KINDS=6")

# Whether the code keeps its secrets out of jumps and addresses is a
# question for Valgrind, where it is installed with its header. Code that
# is built with the sanitizers does not run under it.
include(CheckIncludeFile)
find_program(VALGRIND valgrind)
check_include_file(valgrind/memcheck.h HAVE_VALGRIND_MEMCHECK)
if(VALGRIND AND HAVE_VALGRIND_MEMCHECK AND NOT CMAKE_C_FLAGS MATCHES "-fsanitize")
  foreach(module chachapoly mlkem transport)
    add_executable(${module}_secrets ${module}_secrets.c)
    target_link_libraries(${module}_secrets PRIVATE flowcoin_core)
    add_test(NAME ${module}_secrets
      COMMAND ${VALGRIND} --quiet --error-exitcode=1 $<TARGET_FILE:${module}_secrets>)
  endforeach()
endif()

# A second opinion on random inputs, where OpenSSL is installed with both
# algorithms, which it has from version 3.5 on.
find_package(OpenSSL 3.5 QUIET)
if(OpenSSL_FOUND)
  add_executable(differ differ.c)
  target_link_libraries(differ PRIVATE flowcoin_core OpenSSL::Crypto)
  add_test(NAME differ COMMAND differ)
endif()

# What becomes of the cards of a process whose program reads where a card
# has no memory, and whether a product on a card reads only its matrices.
# Every such fault goes into the log of the system, so no test asks: the
# programs are built, and run by hand.
foreach(module card nvfp4)
  add_executable(${module}_faults ${module}_faults.c)
  target_link_libraries(${module}_faults PRIVATE flowcoin_core)
endforeach()

add_executable(bench_flowcoin
  bench.c
  chachapoly_bench.c
  keccak_bench.c
  mlkem_bench.c
  nvfp4_bench.c
  slhdsa_bench.c
  transport_bench.c
)
target_link_libraries(bench_flowcoin PRIVATE flowcoin_core)
