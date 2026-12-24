// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#ifndef CARD_SPIRV_NUMBERS_H
#define CARD_SPIRV_NUMBERS_H

#include <stdint.h>

// The numbers of SPIR-V that an entry is made of, under the names that
// SPIR-V has for them. vulkan/spirv.c writes them into the words of a
// module, and cuda/ptx.c reads them there.

enum : uint32_t {
    // The first words of a module: what tells it from other bytes, and
    // version 1.6 of the language.
    CARD_SPIRV_MAGIC = 0x07230203,
    CARD_SPIRV_VERSION_1_6 = 0x00010600,

    // The instructions that an entry is made of besides its operations.
    CARD_SPIRV_OP_EXT_INST_IMPORT = 11,
    CARD_SPIRV_OP_EXT_INST = 12,
    CARD_SPIRV_OP_MEMORY_MODEL = 14,
    CARD_SPIRV_OP_ENTRY_POINT = 15,
    CARD_SPIRV_OP_EXECUTION_MODE = 16,
    CARD_SPIRV_OP_CAPABILITY = 17,
    CARD_SPIRV_OP_TYPE_VOID = 19,
    CARD_SPIRV_OP_TYPE_BOOL = 20,
    CARD_SPIRV_OP_TYPE_INT = 21,
    CARD_SPIRV_OP_TYPE_VECTOR = 23,
    CARD_SPIRV_OP_TYPE_ARRAY = 28,
    CARD_SPIRV_OP_TYPE_RUNTIME_ARRAY = 29,
    CARD_SPIRV_OP_TYPE_STRUCT = 30,
    CARD_SPIRV_OP_TYPE_POINTER = 32,
    CARD_SPIRV_OP_TYPE_FUNCTION = 33,
    CARD_SPIRV_OP_CONSTANT = 43,
    CARD_SPIRV_OP_FUNCTION = 54,
    CARD_SPIRV_OP_FUNCTION_END = 56,
    CARD_SPIRV_OP_VARIABLE = 59,
    CARD_SPIRV_OP_LOAD = 61,
    CARD_SPIRV_OP_STORE = 62,
    CARD_SPIRV_OP_ACCESS_CHAIN = 65,
    CARD_SPIRV_OP_DECORATE = 71,
    CARD_SPIRV_OP_MEMBER_DECORATE = 72,
    CARD_SPIRV_OP_COMPOSITE_EXTRACT = 81,
    CARD_SPIRV_OP_CONVERT_U_TO_PTR = 120,
    CARD_SPIRV_OP_CONTROL_BARRIER = 224,
    CARD_SPIRV_OP_LOOP_MERGE = 246,
    CARD_SPIRV_OP_SELECTION_MERGE = 247,
    CARD_SPIRV_OP_LABEL = 248,
    CARD_SPIRV_OP_BRANCH = 249,
    CARD_SPIRV_OP_BRANCH_CONDITIONAL = 250,
    CARD_SPIRV_OP_RETURN = 253,
    CARD_SPIRV_OP_S_DOT = 4450,

    // What a module needs of a card: programs at all, numbers of 64 bits,
    // memory by its address, and the product of the bytes of two words.
    CARD_SPIRV_CAPABILITY_SHADER = 1,
    CARD_SPIRV_CAPABILITY_INT64 = 11,
    CARD_SPIRV_CAPABILITY_PHYSICAL_STORAGE_BUFFER_ADDRESSES = 5347,
    CARD_SPIRV_CAPABILITY_DOT_PRODUCT = 6019,
    CARD_SPIRV_CAPABILITY_DOT_PRODUCT_INPUT_4X8_BIT_PACKED = 6018,

    // Addresses of 64 bits, the one model of memory that asks nothing
    // more of a card, a program that computes, and the mode that says how
    // many threads its blocks have.
    CARD_SPIRV_ADDRESSING_PHYSICAL_STORAGE_BUFFER_64 = 5348,
    CARD_SPIRV_MEMORY_GLSL450 = 1,
    CARD_SPIRV_MODEL_GL_COMPUTE = 5,
    CARD_SPIRV_MODE_LOCAL_SIZE = 17,

    // Where a variable lies: given to the thread, shared by its block, in
    // the function, among the parameters, in the memory of the card.
    CARD_SPIRV_CLASS_INPUT = 1,
    CARD_SPIRV_CLASS_WORKGROUP = 4,
    CARD_SPIRV_CLASS_FUNCTION = 7,
    CARD_SPIRV_CLASS_PUSH_CONSTANT = 9,
    CARD_SPIRV_CLASS_PHYSICAL_STORAGE_BUFFER = 5349,

    // What is said about a number: a structure is one that a card lays
    // out, how far the elements of an array lie apart, what a variable
    // tells the thread, where a member of a structure lies; and the two
    // things that a thread is told, the place of its block and its own
    // place in it.
    CARD_SPIRV_DECORATION_BLOCK = 2,
    CARD_SPIRV_DECORATION_ARRAY_STRIDE = 6,
    CARD_SPIRV_DECORATION_BUILT_IN = 11,
    CARD_SPIRV_DECORATION_OFFSET = 35,
    CARD_SPIRV_BUILT_IN_WORKGROUP_ID = 26,
    CARD_SPIRV_BUILT_IN_LOCAL_INVOCATION_ID = 27,

    // A load or a store says how its address is aligned. A barrier is one
    // of the block, behind which what the block shares is as it was
    // written: the two flags of that are AcquireRelease and
    // WorkgroupMemory. The product takes its bytes from words. And the
    // instruction that finds the highest bit, which is one of the library
    // GLSL.std.450.
    CARD_SPIRV_ACCESS_ALIGNED = 2,
    CARD_SPIRV_SCOPE_WORKGROUP = 2,
    CARD_SPIRV_SEMANTICS_OF_SHARED = 0x8 | 0x100,
    CARD_SPIRV_PACKED_VECTOR_FORMAT_4X8_BIT = 0,
    CARD_SPIRV_GLSL_FIND_U_MSB = 75,
};

#endif
