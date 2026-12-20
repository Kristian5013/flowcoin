# FlowCoin — post-quantum UTXO cryptocurrency.
# Pure C23, zero external dependencies. Build with CMake + Ninja.
cmake_minimum_required(VERSION 3.28)

project(FlowCoin
    VERSION 0.1.0
    DESCRIPTION "Post-quantum UTXO cryptocurrency using SLH-DSA and ML-KEM"
    LANGUAGES C)

option(FLOWCOIN_BUILD_TESTS "Build the test suite" ON)
option(FLOWCOIN_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" ON)

set(CMAKE_C_STANDARD 23)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    add_compile_options(
        -Wall -Wextra -Wpedantic
        -Wshadow -Wstrict-prototypes -Wmissing-prototypes
        -Wdeclaration-after-statement -Wold-style-definition
        -Wredundant-decls -Wunused-macros
        -Wcast-qual -Wsign-conversion)
    if(FLOWCOIN_WARNINGS_AS_ERRORS)
        add_compile_options(-Werror)
    endif()
endif()

add_subdirectory(src)
if(FLOWCOIN_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()
