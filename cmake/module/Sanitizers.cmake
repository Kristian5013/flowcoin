# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit

include_guard(GLOBAL)
include(CheckCXXSourceCompiles)

# Whether a program builds and links with the flags. The answer is cached
# under a name made from them, so other flags are checked anew.
function(check_links_with result flags)
  string(MAKE_C_IDENTIFIER "LINKS_WITH${flags}" cache_name)
  list(JOIN flags " " CMAKE_REQUIRED_FLAGS)
  set(CMAKE_REQUIRED_LINK_OPTIONS ${flags})
  check_cxx_source_compiles("int main() { return 0; }" ${cache_name})
  set(${result} ${${cache_name}} PARENT_SCOPE)
endfunction()

# add_sanitizers(<sanitizers>)
#
# Build and link everything that follows with the sanitizers given as for
# -fsanitize=, such as address,undefined. Without the UBSan runtime
# (libubsan), undefined behaviour stops the program with a trap instead of
# a report.
function(add_sanitizers sanitizers)
  set(flags -fsanitize=${sanitizers} -fno-omit-frame-pointer)
  check_links_with(links "${flags}")
  if(NOT links AND sanitizers MATCHES "(^|,)undefined(,|$)")
    list(APPEND flags -fsanitize-trap=undefined)
    check_links_with(links "${flags}")
    if(links)
      message(STATUS "No UBSan runtime: undefined behaviour traps instead of being reported")
    endif()
  endif()
  if(NOT links)
    message(FATAL_ERROR "Cannot build with -fsanitize=${sanitizers}: are the sanitizer runtimes installed?")
  endif()
  add_compile_options(${flags})
  add_link_options(${flags})
endfunction()
