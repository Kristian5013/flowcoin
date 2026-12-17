# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit

include_guard(GLOBAL)

function(print_summary_line name value)
  string(LENGTH "${name}" length)
  math(EXPR dots "38 - ${length}")
  string(REPEAT "." ${dots} padding)
  message(STATUS "  ${name} ${padding} ${value}")
endfunction()

# print_summary()
#
# Show what the configuration builds, with which compiler and flags.
function(print_summary)
  get_property(is_multi_config GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)
  if(is_multi_config)
    set(build_type "chosen at build time")
    set(flags "${CMAKE_CXX_FLAGS}")
  else()
    set(build_type "${CMAKE_BUILD_TYPE}")
    string(TOUPPER "${CMAKE_BUILD_TYPE}" config)
    string(STRIP "${CMAKE_CXX_FLAGS} ${CMAKE_CXX_FLAGS_${config}}" flags)
  endif()
  if(NOT FLOWCOIN_SANITIZERS)
    set(sanitizers "none")
  else()
    set(sanitizers "${FLOWCOIN_SANITIZERS}")
  endif()

  message(STATUS "")
  message(STATUS "FlowCoin ${PROJECT_VERSION}")
  message(STATUS "")
  print_summary_line("Unit tests (test_flowcoin)" ${FLOWCOIN_BUILD_TESTS})
  print_summary_line("Benchmarks (bench_flowcoin)" ${FLOWCOIN_BUILD_BENCH})
  print_summary_line("x86-64 SIMD back ends" ${FLOWCOIN_X86_64})
  print_summary_line("Constant-time tests under valgrind" ${FLOWCOIN_CT_VALGRIND})
  print_summary_line("C++ compiler" "${CMAKE_CXX_COMPILER_ID} ${CMAKE_CXX_COMPILER_VERSION}")
  print_summary_line("Build type" "${build_type}")
  print_summary_line("C++ flags" "${flags}")
  print_summary_line("Sanitizers" "${sanitizers}")
  print_summary_line("Warnings as errors" ${FLOWCOIN_WERROR})
  print_summary_line("Lock order checks" ${FLOWCOIN_DEBUG_LOCKORDER})
  message(STATUS "")
endfunction()
