# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit

include_guard(GLOBAL)

# embed_test_data(<target> <file>...)
#
# Compile test data files into the target, so that the tests read no files
# at run time. src/test/data/NAME.EXT becomes the header <test/data/NAME.h>,
# which defines flow::test::data::NAME, a std::span over the file's bytes.
function(embed_test_data target)
  foreach(file IN LISTS ARGN)
    cmake_path(GET file STEM name)
    set(source ${PROJECT_SOURCE_DIR}/src/test/data/${file})
    set(header ${PROJECT_BINARY_DIR}/src/test/data/${name}.h)
    add_custom_command(
      OUTPUT ${header}
      COMMAND ${CMAKE_COMMAND} -DSOURCE_PATH=${source} -DHEADER_PATH=${header} -DNAME=${name}
              -P ${PROJECT_SOURCE_DIR}/cmake/script/EmbedFile.cmake
      DEPENDS ${source} ${PROJECT_SOURCE_DIR}/cmake/script/EmbedFile.cmake
      COMMENT "Embedding test data ${file}"
      VERBATIM
    )
    target_sources(${target} PRIVATE ${header})
  endforeach()
  target_include_directories(${target} PRIVATE ${PROJECT_BINARY_DIR}/src)
endfunction()
