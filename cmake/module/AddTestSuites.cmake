# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit

include_guard(GLOBAL)

# add_test_suites(<target>)
#
# Register one ctest test for each suite of the test binary, found in its
# sources by their FLOW_TEST(suite, name) lines, so that ctest -j runs the
# suites in parallel. Bitcoin Core does the same for its Boost suites.
function(add_test_suites target)
  get_target_property(sources ${target} SOURCES)
  get_target_property(source_dir ${target} SOURCE_DIR)
  set(suites "")
  foreach(source IN LISTS sources)
    if(NOT source MATCHES "\\.cpp$")
      continue()
    endif()
    cmake_path(ABSOLUTE_PATH source BASE_DIRECTORY ${source_dir})
    # A new suite in an existing file must show up without a manual reconfigure.
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${source})
    file(STRINGS ${source} lines REGEX "^FLOW_TEST\\([a-z0-9_]+,")
    foreach(line IN LISTS lines)
      string(REGEX REPLACE "^FLOW_TEST\\(([a-z0-9_]+),.*" "\\1" suite "${line}")
      list(APPEND suites ${suite})
    endforeach()
  endforeach()
  list(REMOVE_DUPLICATES suites)
  foreach(suite IN LISTS suites)
    add_test(NAME ${suite} COMMAND ${target} --run_test=${suite})
  endforeach()
endfunction()
