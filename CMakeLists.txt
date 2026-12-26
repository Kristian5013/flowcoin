cmake_minimum_required(VERSION 3.25)

project(FlowCoin
  VERSION 0.1.0
  DESCRIPTION "Post-quantum cryptocurrency that pays for neural-network training"
  HOMEPAGE_URL "https://flowcoin.org"
  LANGUAGES C ASM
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
  chain/coins.c
  chain/script.c
  chain/transaction.c
  chain/work.c
  crypto/chachapoly.c
  crypto/keccak.c
  crypto/mlkem.c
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

# A file is included by its path from this directory, wherever the file
# that includes it lies. The paths are followed through -iquote, which
# serves #include "..." only, so a header here never stands in for a system
# header of the same name.
set(core_headers "-iquote${PROJECT_SOURCE_DIR}")

# SQIsign is not written here. The directory SQIsign holds the library of
# its authors as they published it: github.com/SQISign/the-sqisign at
# commit 4392da594bbd099b6ecd7b2fa8431c2ba498c4cc of 16 December 2026, with
# no file changed, and the code here calls it by its own interface,
# SQIsign/include/sig.h. Its own build files make three parameter sets,
# their tests and the programs around them. From here only the set of
# FlowCoin is built, NIST-V, which the library names p664_17: the files
# that its build takes for that set, with the definitions and the options
# that its build gives them.
set(sqisign_common
  SQIsign/src/common/generic/fips202.c
  SQIsign/src/common/generic/mem.c
  SQIsign/src/common/generic/prng.c
  SQIsign/src/common/generic/tools.c
)
set(sqisign_parts
  SQIsign/src/sqisign.c
  SQIsign/src/ec/ref/lvlx/basis.c
  SQIsign/src/ec/ref/lvlx/biextension.c
  SQIsign/src/ec/ref/lvlx/ec.c
  SQIsign/src/ec/ref/lvlx/isog.c
  SQIsign/src/ec/ref/lvlx/normalize.c
  SQIsign/src/hd/ref/lvlx/gluing.c
  SQIsign/src/hd/ref/lvlx/hd.c
  SQIsign/src/hd/ref/lvlx/splitting.c
  SQIsign/src/hd/ref/lvlx/theta_isogenies.c
  SQIsign/src/hd/ref/lvlx/theta_structure.c
  SQIsign/src/id2iso/ref/lvlx/dim2id2iso.c
  SQIsign/src/id2iso/ref/lvlx/id2iso.c
  SQIsign/src/mp/ref/lvlx/modqx.c
  SQIsign/src/mp/ref/lvlx/mp.c
  SQIsign/src/precomp/ref/p664_17/e0_basis.c
  SQIsign/src/precomp/ref/p664_17/ec_params.c
  SQIsign/src/precomp/ref/p664_17/endomorphism_action.c
  SQIsign/src/precomp/ref/p664_17/quaternion_data.c
  SQIsign/src/precomp/ref/p664_17/torsion_constants.c
  SQIsign/src/quaternion/ref/lvlx/algebra.c
  SQIsign/src/quaternion/ref/lvlx/dim2.c
  SQIsign/src/quaternion/ref/lvlx/dim4.c
  SQIsign/src/quaternion/ref/lvlx/finit.c
  SQIsign/src/quaternion/ref/lvlx/ideal.c
  SQIsign/src/quaternion/ref/lvlx/integers.c
  SQIsign/src/quaternion/ref/lvlx/lattice.c
  SQIsign/src/quaternion/ref/lvlx/lll_applications.c
  SQIsign/src/quaternion/ref/lvlx/printer.c
  SQIsign/src/quaternion/ref/lvlx/protocol.c
  SQIsign/src/quaternion/ref/lvlx/qlapoty.c
  SQIsign/src/quaternion/ref/lvlx/stdorder.c
  SQIsign/src/quaternion/ref/lvlx/lll/gaussian_xgcd.c
  SQIsign/src/quaternion/ref/lvlx/lll/lehmer_xgcd.c
  SQIsign/src/quaternion/ref/lvlx/lll/lll_dim4.c
  SQIsign/src/quaternion/ref/lvlx/lll/lll_lg2.c
  SQIsign/src/quaternion/ref/lvlx/test/random_input_generation.c
  SQIsign/src/signature/ref/lvlx/encode_secret.c
  SQIsign/src/signature/ref/lvlx/keygen.c
  SQIsign/src/signature/ref/lvlx/sign.c
  SQIsign/src/verification/ref/lvlx/common.c
  SQIsign/src/verification/ref/lvlx/encode_public.c
  SQIsign/src/verification/ref/lvlx/verify.c
)
set(sqisign_includes
  SQIsign/include
  SQIsign/src/common/generic
  SQIsign/src/common/generic/include
  SQIsign/src/ec/ref/include
  SQIsign/src/hd/ref/include
  SQIsign/src/id2iso/ref/include
  SQIsign/src/mp/ref/include
  SQIsign/src/precomp/ref/p664_17/include
  SQIsign/src/quaternion/ref/include
  SQIsign/src/quaternion/ref/lvlx/internal_quaternion_headers
  SQIsign/src/signature/ref/include
  SQIsign/src/verification/ref/include
)

# The library has the numbers that all of it computes with twice: in
# portable C, which is its build named ref, and with their sum and their
# product in the assembly of the processors of x86-64 that have BMI2 and
# ADX, its build named broadwell, which verifies in three quarters of the
# time. Which of the two it is, is settled when the library is built. A
# build of FlowCoin for x86-64 takes the second: it runs on the processors
# that have BMI2 and ADX, Intel's since 2014 and AMD's since 2017, and on
# no other. A generic build and a build for another architecture take the
# first.
include(CheckCSourceCompiles)
check_c_source_compiles("
#if !defined(__x86_64__)
#error
#endif
int main(void) { return 0; }" FLOWCOIN_X86_64)
if(FLOWCOIN_X86_64 AND NOT FLOWCOIN_GENERIC)
  set(sqisign_build broadwell)
  set(sqisign_definitions SQISIGN_BUILD_TYPE_BROADWELL SQISIGN_GF_IMPL_SAT64)
  list(APPEND sqisign_includes
    SQIsign/src/gf/sat64/include
    SQIsign/src/gf/sat64/p664_17/include
  )
  list(APPEND sqisign_parts
    SQIsign/src/gf/broadwell/p664_17/fp_asm.S
    SQIsign/src/gf/sat64/lvlx/fp2.c
    SQIsign/src/gf/sat64/lvlx/fp_generic.c
    SQIsign/src/gf/sat64/p664_17/fp.c
  )
else()
  set(sqisign_build ref)
  set(sqisign_definitions SQISIGN_BUILD_TYPE_REF SQISIGN_GF_IMPL_REF)
  list(APPEND sqisign_includes SQIsign/src/gf/ref/include)
  list(APPEND sqisign_parts
    SQIsign/src/gf/ref/lvlx/fp.c
    SQIsign/src/gf/ref/lvlx/fp2.c
    SQIsign/src/gf/ref/p664_17/fp_p664_17.c
  )
endif()

# Files of the library, compiled as its authors compile them for release:
# C11 in the dialect of the compiler, optimized in every build of FlowCoin,
# and without its assertions. Warnings are left to its authors. The library
# looks for a type of 128 bits and for the order of the bytes when it is
# configured.
include(CheckTypeSize)
check_type_size(__uint128_t FLOWCOIN_UINT128)
function(sqisign_objects name)
  add_library(${name} OBJECT ${ARGN})
  set_target_properties(${name} PROPERTIES C_STANDARD 11 C_EXTENSIONS ON)
  target_compile_options(${name} PRIVATE -w -O2 -funroll-loops -fno-strict-aliasing)
  target_compile_definitions(${name} PRIVATE
    ${sqisign_definitions} ENABLE_SIGN NDEBUG RADIX_64 SQISIGN_VARIANT=p664_17)
  if(HAVE_FLOWCOIN_UINT128)
    target_compile_definitions(${name} PRIVATE HAVE_UINT128)
  endif()
  if(CMAKE_C_BYTE_ORDER STREQUAL "BIG_ENDIAN")
    target_compile_definitions(${name} PRIVATE TARGET_BIG_ENDIAN)
  endif()
  target_include_directories(${name} PRIVATE ${sqisign_includes})
endfunction()
sqisign_objects(sqisign_parts ${sqisign_parts})
sqisign_objects(sqisign_system
  ${sqisign_common} SQIsign/src/common/generic/randombytes_system.c)
target_compile_definitions(sqisign_system PRIVATE RANDOMBYTES_SYSTEM)

# The library is joined into one object, and of its names only the five
# functions of sig.h stay visible to the rest of the program: it has a
# Keccak of its own whose SHAKE256 and SHA-3 are named as those of this
# code are. Its build puts the parameter set and the build before every
# name. That is taken off the five again, so that they are called as the
# header writes them.
set(sqisign_library ${CMAKE_CURRENT_BINARY_DIR}/sqisign.o)
set(sqisign_functions keypair sign sign_signature open verify)
set(sqisign_renamed "")
set(sqisign_kept "")
foreach(function IN LISTS sqisign_functions)
  list(APPEND sqisign_renamed --redefine-sym
    sqisign_p664_17_${sqisign_build}_sqisign_${function}=sqisign_${function})
  list(APPEND sqisign_kept -G sqisign_${function})
endforeach()
add_custom_command(
  OUTPUT ${sqisign_library}
  COMMAND ${CMAKE_LINKER} -r -o ${sqisign_library}
    $<TARGET_OBJECTS:sqisign_parts> $<TARGET_OBJECTS:sqisign_system>
  COMMAND ${CMAKE_OBJCOPY} ${sqisign_renamed} ${sqisign_library}
  COMMAND ${CMAKE_OBJCOPY} ${sqisign_kept} ${sqisign_library}
  DEPENDS $<TARGET_OBJECTS:sqisign_parts> $<TARGET_OBJECTS:sqisign_system>
  COMMAND_EXPAND_LISTS
  VERBATIM
)
set_source_files_properties(${sqisign_library} PROPERTIES EXTERNAL_OBJECT TRUE GENERATED TRUE)

# The program of the library for its known answers: the keys and the
# signatures that its authors submitted to NIST, which it makes again from
# their seeds. For that the library is given its generator of random bytes
# for tests in place of the one of the system, as its own build gives it.
sqisign_objects(sqisign_known_objects
  ${sqisign_common}
  SQIsign/src/common/generic/randombytes_system.c
  SQIsign/src/common/ref/aes_c.c
  SQIsign/src/common/ref/randombytes_ctrdrbg.c
  SQIsign/src/nistapi/p664_17/api.c
  SQIsign/test/test_kat.c
)
target_compile_definitions(sqisign_known_objects PRIVATE RANDOMBYTES_C)
target_include_directories(sqisign_known_objects PRIVATE
  SQIsign/src/common/ref/include SQIsign/src/nistapi/p664_17)
add_executable(sqisign_known
  $<TARGET_OBJECTS:sqisign_parts> $<TARGET_OBJECTS:sqisign_known_objects>)
set_target_properties(sqisign_known PROPERTIES LINKER_LANGUAGE C)

# What a file of this code needs in order to call the library: the header
# SQIsign/include/sig.h, which declares the functions that sign only when
# asked to, and which is told to leave the names as it writes them.
set(sqisign_interface ENABLE_SIGN DISABLE_NAMESPACING)

# The unspent outputs of the ledger are kept by LMDB, the database of
# Howard Chu and Symas that OpenLDAP is built on. The directory LMDB holds
# it as its authors published it: github.com/LMDB/lmdb at the tag
# LMDB_0.9.36, commit 028f61b6832032174f893484719ed4848d8d60db of 6 August
# 2026, with no file changed, and the code here calls it by its own
# header, LMDB/libraries/liblmdb/lmdb.h. It is two files of C, compiled as
# its Makefile compiles them, with its assertions, and joined into one
# object.
add_library(lmdb_objects OBJECT
  LMDB/libraries/liblmdb/mdb.c
  LMDB/libraries/liblmdb/midl.c
)
set_target_properties(lmdb_objects PROPERTIES C_STANDARD 11 C_EXTENSIONS ON)
target_compile_options(lmdb_objects PRIVATE -w -O2 -pthread)
set(lmdb_library ${CMAKE_CURRENT_BINARY_DIR}/lmdb.o)
add_custom_command(
  OUTPUT ${lmdb_library}
  COMMAND ${CMAKE_LINKER} -r -o ${lmdb_library} $<TARGET_OBJECTS:lmdb_objects>
  DEPENDS $<TARGET_OBJECTS:lmdb_objects>
  COMMAND_EXPAND_LISTS
  VERBATIM
)
set_source_files_properties(${lmdb_library} PROPERTIES EXTERNAL_OBJECT TRUE GENERATED TRUE)

# What opens a library while the program runs is a library itself on some
# systems, and LMDB runs on the threads of the system.
find_package(Threads REQUIRED)
add_library(flowcoin_core STATIC ${core_sources} ${sqisign_library} ${lmdb_library})
target_compile_options(flowcoin_core PUBLIC ${core_headers})
target_compile_definitions(flowcoin_core PUBLIC ${sqisign_interface})
target_include_directories(flowcoin_core SYSTEM PUBLIC SQIsign/include)
target_link_libraries(flowcoin_core PUBLIC ${CMAKE_DL_LIBS} Threads::Threads)

# The core again, as a single translation unit. It may later be released in
# that form, as SQLite is, which needs every name at file scope to be unique
# across the core; building it this way keeps that true.
set(onefile "")
foreach(source IN LISTS core_sources)
  string(APPEND onefile "#include \"${source}\"\n")
endforeach()
file(CONFIGURE OUTPUT core_onefile.c CONTENT "${onefile}" @ONLY)

add_library(flowcoin_core_onefile STATIC
  ${CMAKE_CURRENT_BINARY_DIR}/core_onefile.c ${sqisign_library} ${lmdb_library})
target_compile_options(flowcoin_core_onefile PUBLIC ${core_headers})
target_compile_definitions(flowcoin_core_onefile PUBLIC ${sqisign_interface})
target_include_directories(flowcoin_core_onefile SYSTEM PUBLIC SQIsign/include)
target_link_libraries(flowcoin_core_onefile PUBLIC ${CMAKE_DL_LIBS} Threads::Threads)

enable_testing()

add_subdirectory(test)
