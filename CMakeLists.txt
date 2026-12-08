# FlowCoin — CMake build; ctest for tests.
cmake_minimum_required(VERSION 3.24)
project(flowcoin CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
endif()

add_compile_options(-Wall -Wextra)

# Sanitizer build: cmake -B build-asan -DFLOWCOIN_ASAN=ON
option(FLOWCOIN_ASAN "AddressSanitizer + UndefinedSanitizer" OFF)
if(FLOWCOIN_ASAN)
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -g)
    add_link_options(-fsanitize=address,undefined)
endif()

add_library(flowcoin STATIC
    src/main.cpp
)
target_include_directories(flowcoin PUBLIC src)

# Per-file -O3 for the workload-critical files (keccak lands next):
# set_source_files_properties(src/keccak.cpp PROPERTIES COMPILE_OPTIONS "-O3")

enable_testing()

add_executable(test_ledger tests/test_ledger.cpp)
target_link_libraries(test_ledger PRIVATE flowcoin)
add_test(NAME ledger COMMAND test_ledger)