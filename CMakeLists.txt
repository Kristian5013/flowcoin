cmake_minimum_required(VERSION 3.25)

project(FlowCoin
  VERSION 0.1.0
  DESCRIPTION "Post-quantum cryptocurrency that pays for neural-network training"
  HOMEPAGE_URL "https://flowcoin.org"
  LANGUAGES C
)

option(FLOWCOIN_WERROR "Treat compiler warnings as errors" OFF)
option(FLOWCOIN_GENERIC "Build only the code that every processor runs" OFF)

# ISO C23, without the compiler's dialect.
set(CMAKE_C_STANDARD 23)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

# Assertions guard invariants that must hold in production as well, so no
# build type removes them.
foreach(config RELEASE RELWITHDEBINFO MINSIZEREL)
  string(REPLACE "-DNDEBUG" "" CMAKE_C_FLAGS_${config} "${CMAKE_C_FLAGS_${config}}")
endforeach()
string(REPLACE "-O3" "-O2" CMAKE_C_FLAGS_RELEASE "${CMAKE_C_FLAGS_RELEASE}")

add_compile_options(
  -Wall
  -Wextra
  -Wpedantic
  -Wcast-qual
  -Wconversion
  -Wdouble-promotion
  -Wformat=2
  -Wmissing-prototypes
  -Wnull-dereference
  -Wshadow
  -Wstrict-prototypes
  -Wundef
  -Wvla
)
if(FLOWCOIN_WERROR)
  add_compile_options(-Werror)
endif()

# A generic build leaves out the code written for one architecture. What
# remains is what every other architecture runs, so this is how that code
# is built and tested on a machine of an architecture that has its own.
if(FLOWCOIN_GENERIC)
  add_compile_definitions(CPU_GENERIC)
endif()

# The code lies in a directory for each part of the system: base, which
# every other part stands on, crypto, net, chain, which holds the rules of
# the ledger, and engine, which trains the model and runs it. The engine
# has a back end for each kind of processor, and each of these a directory
# of its own there: cpu, cuda and vulkan.
# Sources are listed one by one, so a file is never built by accident or
# left out without notice.
#
# No file is compiled for an instruction set beyond the baseline of the
# target. Code that needs more says so function by function, in the source,
# and runs only after cpu_features() allows it.

# The core: everything that computes. It reaches outside the process for
# one thing, a graphics card, through the library of the card's driver,
# which is opened while the program runs where there is one.
set(core_sources
  base/cpu.c
  chain/block.c
  chain/script.c
  chain/transaction.c
  chain/work.c
  crypto/chachapoly.c
  crypto/keccak.c
  crypto/mlkem.c
  crypto/slhdsa.c
  engine/card.c
  engine/card_code.c
  engine/float32.c
  engine/float32_card.c
  engine/model.c
  engine/model_card.c
  engine/nvfp4.c
  engine/nvfp4_card.c
  engine/cpu/nvfp4_avx2.c
  engine/cuda/driver.c
  engine/cuda/nvfp4.c
  engine/cuda/ptx.c
  engine/vulkan/driver.c
  engine/vulkan/nvfp4.c
  engine/vulkan/spirv.c
  net/transport.c
)

# SQIsign is a library of its own beside the core, with a directory for
# each of its parts.
set(sqisign_sources
  sqisign/sqisign.c
  sqisign/curve/curve.c
  sqisign/field/fp.c
  sqisign/field/fp2.c
  sqisign/field/fp_x86_64.c
  sqisign/theta/theta.c
  sqisign/verify/verify.c
)

# A file is included by its path from this directory, wherever the file
# that includes it lies. The paths are followed through -iquote, which
# serves #include "..." only, so a header here never stands in for a system
# header of the same name.
set(core_headers "-iquote${PROJECT_SOURCE_DIR}")

# What opens a library while the program runs is a library itself on some
# systems.
add_library(flowcoin_core STATIC ${core_sources})
target_compile_options(flowcoin_core PUBLIC ${core_headers})
target_link_libraries(flowcoin_core PUBLIC ${CMAKE_DL_LIBS})

# SQIsign stands on the core, whose Keccak it hashes with, and whatever
# links the core gets SQIsign with it.
add_library(sqisign STATIC ${sqisign_sources})
target_compile_options(sqisign PUBLIC ${core_headers})
target_link_libraries(sqisign PUBLIC flowcoin_core)
target_link_libraries(flowcoin_core PUBLIC sqisign)

# The core again, as a single translation unit. It may later be released in
# that form, as SQLite is, which needs every name at file scope to be unique
# across the core; building it this way keeps that true.
set(onefile "")
foreach(source IN LISTS core_sources)
  string(APPEND onefile "#include \"${source}\"\n")
endforeach()
file(CONFIGURE OUTPUT core_onefile.c CONTENT "${onefile}" @ONLY)

add_library(flowcoin_core_onefile STATIC ${CMAKE_CURRENT_BINARY_DIR}/core_onefile.c)
target_compile_options(flowcoin_core_onefile PUBLIC ${core_headers})
target_link_libraries(flowcoin_core_onefile PUBLIC sqisign ${CMAKE_DL_LIBS})

enable_testing()

add_subdirectory(test)
