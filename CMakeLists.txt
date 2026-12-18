# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit

cmake_minimum_required(VERSION 3.25)

project(FlowCoin
  VERSION 0.1.0
  DESCRIPTION "Post-quantum proof-of-work cryptocurrency"
  LANGUAGES CXX
)

if(NOT CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  message(FATAL_ERROR "FlowCoin supports GCC and Clang only.")
endif()

option(FLOWCOIN_BUILD_TESTS "Build the unit tests (test_flowcoin)" ON)
option(FLOWCOIN_BUILD_BENCH "Build the benchmarks (bench_flowcoin)" ON)
option(FLOWCOIN_WERROR "Treat compiler warnings as errors" OFF)
option(FLOWCOIN_CT_VALGRIND "Run the constant-time tests under valgrind" OFF)
option(FLOWCOIN_DEBUG_LOCKORDER "Check the order locks are taken in (sync.h)" OFF)
set(FLOWCOIN_SANITIZERS "" CACHE STRING "Sanitizers to build with, such as address,undefined")

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${PROJECT_BINARY_DIR}/bin)
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${PROJECT_BINARY_DIR}/lib)

list(APPEND CMAKE_MODULE_PATH ${PROJECT_SOURCE_DIR}/cmake/module)
include(AddTestSuites)
include(EmbedTestData)
include(PrintSummary)
include(ProcessConfigurations)
include(Sanitizers)
include(TryAppendCXXFlags)

find_package(Threads REQUIRED)

# The SIMD back ends in src/crypto are for x86-64. The code picks one at
# run time, for the CPU it runs on.
set(FLOWCOIN_X86_64 OFF)
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$")
  set(FLOWCOIN_X86_64 ON)
endif()

# Warnings for FlowCoin's own targets. A flag the compiler does not know is
# left out, so that one list serves GCC and Clang. -Wno-c2y-extensions is
# Clang's: the LOCK and WITH_LOCK macros name their lock variable with
# __COUNTER__, a C2y extension Clang warns about under -Wpedantic, and that
# is how Bitcoin Core names them too.
add_library(flowcoin_warnings INTERFACE)
try_append_cxx_flags(
  -Wall -Wextra -Wpedantic -Wformat=2 -Wshadow=local -Wvla -Wundef
  -Wdate-time -Wduplicated-branches -Wduplicated-cond -Wlogical-op
  -Wimplicit-fallthrough -Wsuggest-override -Wbidi-chars=any -Wthread-safety
  -Wno-c2y-extensions
  TARGET flowcoin_warnings
)
if(FLOWCOIN_WERROR)
  target_compile_options(flowcoin_warnings INTERFACE -Werror)
endif()

if(FLOWCOIN_SANITIZERS)
  add_sanitizers(${FLOWCOIN_SANITIZERS})
endif()

# Every translation unit must agree on it: it changes what sync.h declares.
if(FLOWCOIN_DEBUG_LOCKORDER)
  add_compile_definitions(DEBUG_LOCKORDER)
endif()

# For the constant-time check (src/crypto/ct.h), the hooks that mark
# secrets become valgrind client requests, and ctest runs the constant_time
# tests under memcheck. Use an optimized build: that is the code that ships.
if(FLOWCOIN_CT_VALGRIND)
  find_path(VALGRIND_INCLUDE_DIR valgrind/memcheck.h REQUIRED)
  find_program(VALGRIND_EXECUTABLE valgrind REQUIRED)
  add_compile_definitions(FLOWCOIN_CT_VALGRIND)
  include_directories(SYSTEM ${VALGRIND_INCLUDE_DIR})
endif()

if(FLOWCOIN_BUILD_TESTS)
  enable_testing()
endif()

# The version and the build's settings, for the code: flowcoin-build-config.h
# in the build tree, which flowcoin_util puts on every target's include path.
configure_file(cmake/flowcoin-build-config.h.in ${PROJECT_BINARY_DIR}/src/flowcoin-build-config.h @ONLY)

add_subdirectory(src)

print_summary()
