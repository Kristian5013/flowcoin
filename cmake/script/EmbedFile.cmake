# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit

# Write a C++ header that holds the bytes of a file.
#
#   cmake -DSOURCE_PATH=<file> -DHEADER_PATH=<header> -DNAME=<identifier> -P EmbedFile.cmake
#
# The header defines flow::test::data::<NAME>, a std::span<const uint8_t>
# over the file's contents.

foreach(var IN ITEMS SOURCE_PATH HEADER_PATH NAME)
  if(NOT DEFINED ${var})
    message(FATAL_ERROR "EmbedFile.cmake: ${var} is not set")
  endif()
endforeach()

file(READ "${SOURCE_PATH}" hex HEX)
if(hex STREQUAL "")
  message(FATAL_ERROR "EmbedFile.cmake: ${SOURCE_PATH} is empty")
endif()
# Sixteen bytes (32 hex digits) per line, then each byte as 0xNN.
string(REGEX REPLACE "................................" "\\0\n" lines "${hex}")
string(REGEX REPLACE "([0-9a-f][0-9a-f])" "0x\\1," bytes "${lines}")

cmake_path(GET SOURCE_PATH FILENAME source_name)
string(TOUPPER "FLOWCOIN_TEST_DATA_${NAME}_H" guard)
file(WRITE "${HEADER_PATH}.tmp"
"// Generated from ${source_name} by cmake/script/EmbedFile.cmake. Do not edit.

#ifndef ${guard}
#define ${guard}

#include <cstdint>
#include <span>

namespace flow::test::data {

inline constexpr uint8_t ${NAME}_bytes[] = {
${bytes}
};

inline constexpr std::span<const uint8_t> ${NAME}{${NAME}_bytes};

} // namespace flow::test::data

#endif // ${guard}
")
file(COPY_FILE "${HEADER_PATH}.tmp" "${HEADER_PATH}" ONLY_IF_DIFFERENT)
file(REMOVE "${HEADER_PATH}.tmp")
