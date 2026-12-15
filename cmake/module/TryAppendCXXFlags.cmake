# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit

include_guard(GLOBAL)
include(CheckCXXCompilerFlag)

# try_append_cxx_flags(<flag>... TARGET <interface library>)
#
# Add each flag the compiler accepts to the target's compile options, and
# leave out the others.
function(try_append_cxx_flags)
  cmake_parse_arguments(PARSE_ARGV 0 ARG "" "TARGET" "")
  foreach(flag IN LISTS ARG_UNPARSED_ARGUMENTS)
    string(MAKE_C_IDENTIFIER "CXX_SUPPORTS${flag}" supported)
    check_cxx_compiler_flag(${flag} ${supported})
    if(${supported})
      target_compile_options(${ARG_TARGET} INTERFACE ${flag})
    endif()
  endforeach()
endfunction()
