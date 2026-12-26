# Everything that is not the product: tests, their known answers and
# benchmarks. What serves all modules lies here, and each module has a
# directory of its name, with the same names for the same things in each:
#
#   tests.c     what the module offers
#   parts.c     what lies inside it, which its callers do not see
#   vectors.h   known answers, written by vectors.py
#   secrets.c   a program for Valgrind: no secret decides a jump
#   faults.c    a program run by hand: what a card makes of a bad address
#   bench.c     how fast the module is
#   mutants.py  the defects that mutate.py puts into it for the tests to find

set(test_sources
  main.c
  check.c
  block/tests.c
  bytes/tests.c
  card/parts.c
  card/tests.c
  chachapoly/parts.c
  chachapoly/tests.c
  cpu/tests.c
  float32/parts.c
  float32/tests.c
  keccak/tests.c
  mlkem/parts.c
  mlkem/tests.c
  model/parts.c
  model/tests.c
  nvfp4/parts.c
  nvfp4/tests.c
  script/tests.c
  slhdsa/parts.c
  slhdsa/tests.c
  sqisign/tests.c
  transaction/tests.c
  transport/parts.c
  transport/tests.c
  work/tests.c
)

# The tests look at what a function leaves on its stack by running it on a
# thread, whose stack they provide. And they take a logarithm and a root
# from the library of the system, for the loss of a model.
find_package(Threads REQUIRED)

# The tests run against the core as it is built for use, and against the
# core built as a single translation unit.
add_executable(test_flowcoin ${test_sources})
target_link_libraries(test_flowcoin PRIVATE flowcoin_core Threads::Threads m)
add_test(NAME flowcoin COMMAND test_flowcoin)

add_executable(test_flowcoin_onefile ${test_sources})
target_link_libraries(test_flowcoin_onefile PRIVATE flowcoin_core_onefile Threads::Threads m)
add_test(NAME flowcoin_onefile COMMAND test_flowcoin_onefile)

# The known answers of the library of SQIsign, by its own program, which
# looks for them two directories above the one that it runs in. Where the
# library is built with assembly, the program runs on a processor that has
# BMI2 and ADX, and this is asked of the processor that configures the
# build. With the sanitizers one answer is made again and not a hundred.
include(CheckCSourceRuns)
check_c_source_runs("int main(void) { return !(__builtin_cpu_supports(\"adx\") &&
  __builtin_cpu_supports(\"bmi2\")); }" HAVE_BMI2_AND_ADX)
if(sqisign_build STREQUAL "ref" OR HAVE_BMI2_AND_ADX)
  if(CMAKE_C_FLAGS MATCHES "-fsanitize")
    set(sqisign_known_records 0)
  else()
    set(sqisign_known_records "")
  endif()
  add_test(NAME sqisign_known COMMAND sqisign_known ${sqisign_known_records}
    WORKING_DIRECTORY ${PROJECT_SOURCE_DIR}/SQIsign/src/nistapi)
endif()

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
    add_executable(${module}_secrets ${module}/secrets.c)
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
  add_executable(${module}_faults ${module}/faults.c)
  target_link_libraries(${module}_faults PRIVATE flowcoin_core)
endforeach()

add_executable(bench_flowcoin
  bench.c
  block/bench.c
  chachapoly/bench.c
  float32/bench.c
  keccak/bench.c
  mlkem/bench.c
  model/bench.c
  nvfp4/bench.c
  script/bench.c
  slhdsa/bench.c
  sqisign/bench.c
  transaction/bench.c
  transport/bench.c
)
target_link_libraries(bench_flowcoin PRIVATE flowcoin_core)
