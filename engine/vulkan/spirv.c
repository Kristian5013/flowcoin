// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "engine/vulkan/spirv.h"

#include "engine/card_backend.h"

#include <assert.h>
#include <string.h>

#if defined(CARD_LIBRARIES)
#include <threads.h>
#endif

// An entry in SPIR-V while it is built.
//
// A module of SPIR-V is a row of words: five that say what it is, and then
// instructions. An instruction begins with a word that holds its length in
// words above its number, and what it computes or declares it gives a
// number, by which the later instructions take it. The instructions come
// in a fixed order of parts: what the module needs of a card and where it
// starts, what it says about its numbers, then the types, the constants
// and the variables outside the function, and last the function, whose
// own variables come first in it.
//
// An entry is built in all these parts at once, since a constant or a
// variable is first asked for in the middle of the function. So each part
// is kept by itself until the end, when they are put together.

enum : size_t {
    // The words that each part before the instructions of the function
    // has room for, and where those instructions are kept meanwhile,
    // which is behind all of them.
    CARD_CODE_HEAD = 64,
    CARD_CODE_NOTES = 128,
    CARD_CODE_TYPES = 3072,
    CARD_CODE_VARIABLES = 512,
    CARD_CODE_FRONT = CARD_CODE_HEAD + CARD_CODE_NOTES + CARD_CODE_TYPES + CARD_CODE_VARIABLES,
    // The variables outside the function, the loops and conditions that
    // are open at a time, and the values that an operation takes.
    CARD_CODE_GLOBALS = 16,
    CARD_CODE_NEST = 8,
    CARD_CODE_VALUES = 3,
};

// A loop or a condition that is open: the places of the function that it
// jumps to.
struct card_code_nest {
    bool loop;
    bool tested;
    uint32_t head;
    uint32_t body;
    uint32_t step;
    uint32_t after;
};

struct card_code {
    // The instructions of the function, from CARD_CODE_FRONT on, and in
    // the end the module.
    uint32_t words[CARD_WORDS];
    size_t count;
    uint32_t notes[CARD_CODE_NOTES];
    size_t notes_count;
    uint32_t types[CARD_CODE_TYPES];
    size_t types_count;
    uint32_t variables[CARD_CODE_VARIABLES];
    size_t variables_count;
    uint32_t globals[CARD_CODE_GLOBALS];
    size_t globals_count;
    // Which of the numbers that the entry gives out stand for a number of
    // 32 or of 64 bits: for each of those its type, and zero for all
    // others, which is the type of no number. An entry gives out fewer
    // numbers than it has words, since each comes with an instruction of
    // two words or more.
    uint8_t widths[CARD_WORDS];
    // The number that the next instruction gives to what it makes.
    uint32_t next;
    size_t threads;
    // The parameters that the entry reads, and the words that its threads
    // share.
    size_t parameters;
    size_t shared;
    // The numbers of what every entry declares: the types of the values
    // and the type of nothing; three words in a row, which is how a thread
    // is told its place, and the variables that hold the place in the
    // block and that of the block; the parameters; for each type of
    // number an array of such numbers in the memory of the card, as a
    // pointer to it and to one number of it; pointers to a shared word and
    // to a variable of each type; the library of instructions that the
    // module names; the function, its type and where it starts.
    uint32_t type[3];
    uint32_t nothing;
    uint32_t triple;
    uint32_t thread;
    uint32_t block;
    uint32_t arguments;
    uint32_t argument;
    uint32_t memory[3];
    uint32_t number[3];
    uint32_t shared_word;
    uint32_t variable[3];
    uint32_t library;
    uint32_t function;
    uint32_t function_type;
    uint32_t start;
    struct card_code_nest nest[CARD_CODE_NEST];
    size_t nested;
};

// The numbers of SPIR-V, under the names that it has for them.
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

// The operands of an instruction: an array of them, and their number.
#define CARD_CODE_LIST(...)                                                                   \
    (const uint32_t[]){__VA_ARGS__}, sizeof((const uint32_t[]){__VA_ARGS__}) / sizeof(uint32_t)

// Adds an instruction to words, of which there are `*count` and room for
// `room`.
static void card_code_put(uint32_t *words, size_t *count, size_t room, uint32_t instruction,
                          const uint32_t *operands, size_t operands_count)
{
    assert(*count + operands_count < room);
    words[(*count)++] = (uint32_t)(operands_count + 1) << 16 | instruction;
    for (size_t i = 0; i < operands_count; i++) {
        words[(*count)++] = operands[i];
    }
}

// An instruction of the function that makes nothing.
static void card_code_add(struct card_code *code, uint32_t instruction, const uint32_t *operands,
                          size_t count)
{
    card_code_put(code->words + CARD_CODE_FRONT, &code->count, CARD_WORDS - CARD_CODE_FRONT,
                  instruction, operands, count);
}

// One that makes a value of the type of the given number. Returns the
// number of the value.
static uint32_t card_code_value(struct card_code *code, uint32_t instruction, uint32_t type,
                                const uint32_t *operands, size_t count)
{
    uint32_t all[2 + CARD_CODE_VALUES] = {type, code->next++};

    assert(count <= CARD_CODE_VALUES);
    for (size_t i = 0; i < count; i++) {
        all[2 + i] = operands[i];
    }
    card_code_add(code, instruction, all, 2 + count);
    for (enum card_type of = CARD_WORD; of <= CARD_WIDE; of++) {
        if (type == code->type[of]) {
            code->widths[all[1]] = (uint8_t)of;
        }
    }
    return all[1];
}

// Whether what an entry was given as a value is a number of the given
// type, which is one of 32 or of 64 bits.
static bool card_code_is(const struct card_code *code, uint32_t value, enum card_type type)
{
    static_assert(CARD_WORD != 0 && CARD_WIDE != 0);
    return value < code->next && code->widths[value] == type;
}

// A type. Returns its number.
static uint32_t card_code_type(struct card_code *code, uint32_t instruction,
                               const uint32_t *operands, size_t count)
{
    uint32_t all[1 + CARD_PARAMETERS] = {code->next++};

    assert(count <= CARD_PARAMETERS);
    for (size_t i = 0; i < count; i++) {
        all[1 + i] = operands[i];
    }
    card_code_put(code->types, &code->types_count, CARD_CODE_TYPES, instruction, all, 1 + count);
    return all[0];
}

// A variable outside the function, which lies where `place` says and
// whose pointer is of the given type. Returns its number.
static uint32_t card_code_global(struct card_code *code, uint32_t pointer, uint32_t place)
{
    const uint32_t variable = code->next++;

    assert(code->globals_count < CARD_CODE_GLOBALS);
    card_code_put(code->types, &code->types_count, CARD_CODE_TYPES, CARD_SPIRV_OP_VARIABLE,
                  CARD_CODE_LIST(pointer, variable, place));
    code->globals[code->globals_count++] = variable;
    return variable;
}

// What is said about a number.
static void card_code_note(struct card_code *code, uint32_t instruction, const uint32_t *operands,
                           size_t count)
{
    card_code_put(code->notes, &code->notes_count, CARD_CODE_NOTES, instruction, operands, count);
}

// The bytes of a number of a type.
static uint32_t card_code_bytes(enum card_type type)
{
    assert(type == CARD_WORD || type == CARD_WIDE);
    return type == CARD_WORD ? 4 : 8;
}

// Begins an entry for blocks of so many threads: the parts are empty but
// for what every entry declares.
static void card_code_begin(struct card_code *code, size_t threads)
{
    uint32_t members[CARD_PARAMETERS];

    code->count = 0;
    memset(code->widths, 0, sizeof code->widths);
    code->notes_count = 0;
    code->types_count = 0;
    code->variables_count = 0;
    code->globals_count = 0;
    code->next = 1;
    code->threads = threads;
    code->parameters = 0;
    code->shared = 0;
    code->nested = 0;

    code->nothing = card_code_type(code, CARD_SPIRV_OP_TYPE_VOID, nullptr, 0);
    code->type[CARD_BOOL] = card_code_type(code, CARD_SPIRV_OP_TYPE_BOOL, nullptr, 0);
    code->type[CARD_WORD] = card_code_type(code, CARD_SPIRV_OP_TYPE_INT, CARD_CODE_LIST(32, 0));
    code->type[CARD_WIDE] = card_code_type(code, CARD_SPIRV_OP_TYPE_INT, CARD_CODE_LIST(64, 0));
    code->function_type = card_code_type(code, CARD_SPIRV_OP_TYPE_FUNCTION,
                                         CARD_CODE_LIST(code->nothing));

    // The places of the thread and of its block.
    code->triple = card_code_type(code, CARD_SPIRV_OP_TYPE_VECTOR,
                                  CARD_CODE_LIST(code->type[CARD_WORD], 3));
    const uint32_t given = card_code_type(code, CARD_SPIRV_OP_TYPE_POINTER,
                                          CARD_CODE_LIST(CARD_SPIRV_CLASS_INPUT, code->triple));

    code->thread = card_code_global(code, given, CARD_SPIRV_CLASS_INPUT);
    code->block = card_code_global(code, given, CARD_SPIRV_CLASS_INPUT);
    card_code_note(code, CARD_SPIRV_OP_DECORATE,
                   CARD_CODE_LIST(code->thread, CARD_SPIRV_DECORATION_BUILT_IN,
                                  CARD_SPIRV_BUILT_IN_LOCAL_INVOCATION_ID));
    card_code_note(code, CARD_SPIRV_OP_DECORATE,
                   CARD_CODE_LIST(code->block, CARD_SPIRV_DECORATION_BUILT_IN,
                                  CARD_SPIRV_BUILT_IN_WORKGROUP_ID));

    // The parameters: a structure of wide numbers, eight bytes apart.
    for (size_t i = 0; i < CARD_PARAMETERS; i++) {
        members[i] = code->type[CARD_WIDE];
    }
    const uint32_t structure = card_code_type(code, CARD_SPIRV_OP_TYPE_STRUCT, members,
                                              CARD_PARAMETERS);

    card_code_note(code, CARD_SPIRV_OP_DECORATE,
                   CARD_CODE_LIST(structure, CARD_SPIRV_DECORATION_BLOCK));
    for (size_t i = 0; i < CARD_PARAMETERS; i++) {
        card_code_note(code, CARD_SPIRV_OP_MEMBER_DECORATE,
                       CARD_CODE_LIST(structure, (uint32_t)i, CARD_SPIRV_DECORATION_OFFSET,
                                      (uint32_t)(8 * i)));
    }
    code->arguments = card_code_global(
        code,
        card_code_type(code, CARD_SPIRV_OP_TYPE_POINTER,
                       CARD_CODE_LIST(CARD_SPIRV_CLASS_PUSH_CONSTANT, structure)),
        CARD_SPIRV_CLASS_PUSH_CONSTANT);
    code->argument = card_code_type(
        code, CARD_SPIRV_OP_TYPE_POINTER,
        CARD_CODE_LIST(CARD_SPIRV_CLASS_PUSH_CONSTANT, code->type[CARD_WIDE]));

    // The memory of the card: at an address, a structure that is one array
    // without an end of numbers of a type.
    for (enum card_type type = CARD_WORD; type <= CARD_WIDE; type++) {
        const uint32_t array = card_code_type(code, CARD_SPIRV_OP_TYPE_RUNTIME_ARRAY,
                                              CARD_CODE_LIST(code->type[type]));
        const uint32_t whole = card_code_type(code, CARD_SPIRV_OP_TYPE_STRUCT,
                                              CARD_CODE_LIST(array));

        card_code_note(code, CARD_SPIRV_OP_DECORATE,
                       CARD_CODE_LIST(array, CARD_SPIRV_DECORATION_ARRAY_STRIDE,
                                      card_code_bytes(type)));
        card_code_note(code, CARD_SPIRV_OP_DECORATE,
                       CARD_CODE_LIST(whole, CARD_SPIRV_DECORATION_BLOCK));
        card_code_note(code, CARD_SPIRV_OP_MEMBER_DECORATE,
                       CARD_CODE_LIST(whole, 0, CARD_SPIRV_DECORATION_OFFSET, 0));
        code->memory[type] = card_code_type(
            code, CARD_SPIRV_OP_TYPE_POINTER,
            CARD_CODE_LIST(CARD_SPIRV_CLASS_PHYSICAL_STORAGE_BUFFER, whole));
        code->number[type] = card_code_type(
            code, CARD_SPIRV_OP_TYPE_POINTER,
            CARD_CODE_LIST(CARD_SPIRV_CLASS_PHYSICAL_STORAGE_BUFFER, code->type[type]));
    }

    code->shared_word = card_code_type(
        code, CARD_SPIRV_OP_TYPE_POINTER,
        CARD_CODE_LIST(CARD_SPIRV_CLASS_WORKGROUP, code->type[CARD_WORD]));
    for (enum card_type type = CARD_BOOL; type <= CARD_WIDE; type++) {
        code->variable[type] = card_code_type(
            code, CARD_SPIRV_OP_TYPE_POINTER,
            CARD_CODE_LIST(CARD_SPIRV_CLASS_FUNCTION, code->type[type]));
    }
    code->library = code->next++;
    code->function = code->next++;
    code->start = code->next++;
}

// The words of a text as a module holds one: four bytes to a word, the
// first of them lowest, and a zero after the last. Returns how many words
// they are.
static size_t card_code_text(uint32_t *words, const char *text)
{
    const size_t bytes = strlen(text) + 1;
    const size_t count = (bytes + 3) / 4;

    for (size_t i = 0; i < count; i++) {
        words[i] = 0;
    }
    for (size_t i = 0; i < bytes; i++) {
        words[i / 4] |= (uint32_t)(uint8_t)text[i] << 8 * (i % 4);
    }
    return count;
}

// Ends an entry: its words are a module from here on. Returns how many
// they are.
static size_t card_code_finish(struct card_code *code)
{
    static const uint32_t needs[] = {
        CARD_SPIRV_CAPABILITY_SHADER,
        CARD_SPIRV_CAPABILITY_INT64,
        CARD_SPIRV_CAPABILITY_PHYSICAL_STORAGE_BUFFER_ADDRESSES,
        CARD_SPIRV_CAPABILITY_DOT_PRODUCT,
        CARD_SPIRV_CAPABILITY_DOT_PRODUCT_INPUT_4X8_BIT_PACKED,
    };
    uint32_t *const words = code->words;
    // The longest list is that of where the module starts: two numbers,
    // the two words of the name, and the variables outside the function.
    uint32_t list[4 + CARD_CODE_GLOBALS];
    size_t count = 0;
    size_t length;

    assert(code->nested == 0);
    card_code_add(code, CARD_SPIRV_OP_RETURN, nullptr, 0);
    card_code_add(code, CARD_SPIRV_OP_FUNCTION_END, nullptr, 0);

    // What the module is; the third word is for whoever wrote it, and the
    // fourth is above every number that it gives out.
    words[count++] = CARD_SPIRV_MAGIC;
    words[count++] = CARD_SPIRV_VERSION_1_6;
    words[count++] = 0;
    words[count++] = code->next;
    words[count++] = 0;
    for (size_t i = 0; i < sizeof needs / sizeof needs[0]; i++) {
        card_code_put(words, &count, CARD_CODE_FRONT, CARD_SPIRV_OP_CAPABILITY, &needs[i], 1);
    }
    list[0] = code->library;
    length = 1 + card_code_text(list + 1, "GLSL.std.450");
    card_code_put(words, &count, CARD_CODE_FRONT, CARD_SPIRV_OP_EXT_INST_IMPORT, list, length);
    card_code_put(words, &count, CARD_CODE_FRONT, CARD_SPIRV_OP_MEMORY_MODEL,
                  CARD_CODE_LIST(CARD_SPIRV_ADDRESSING_PHYSICAL_STORAGE_BUFFER_64,
                                 CARD_SPIRV_MEMORY_GLSL450));
    // Where the module starts, under the name that the pipeline asks for,
    // and the variables outside the function.
    list[0] = CARD_SPIRV_MODEL_GL_COMPUTE;
    list[1] = code->function;
    length = 2 + card_code_text(list + 2, "main");
    for (size_t i = 0; i < code->globals_count; i++) {
        list[length++] = code->globals[i];
    }
    card_code_put(words, &count, CARD_CODE_FRONT, CARD_SPIRV_OP_ENTRY_POINT, list, length);
    card_code_put(words, &count, CARD_CODE_FRONT, CARD_SPIRV_OP_EXECUTION_MODE,
                  CARD_CODE_LIST(code->function, CARD_SPIRV_MODE_LOCAL_SIZE,
                                 (uint32_t)code->threads, 1, 1));
    memcpy(words + count, code->notes, code->notes_count * sizeof words[0]);
    count += code->notes_count;
    memcpy(words + count, code->types, code->types_count * sizeof words[0]);
    count += code->types_count;
    card_code_put(words, &count, CARD_CODE_FRONT, CARD_SPIRV_OP_FUNCTION,
                  CARD_CODE_LIST(code->nothing, code->function, 0, code->function_type));
    card_code_put(words, &count, CARD_CODE_FRONT, CARD_SPIRV_OP_LABEL, CARD_CODE_LIST(code->start));
    memcpy(words + count, code->variables, code->variables_count * sizeof words[0]);
    count += code->variables_count;
    assert(count <= CARD_CODE_FRONT);
    memmove(words + count, words + CARD_CODE_FRONT, code->count * sizeof words[0]);
    return count + code->count;
}

uint32_t card_code_number(struct card_code *code, enum card_type type, uint64_t value)
{
    const uint32_t words[2] = {(uint32_t)value, (uint32_t)(value >> 32)};
    const size_t count = type == CARD_WIDE ? 2 : 1;

    assert(type == CARD_WORD || type == CARD_WIDE);
    assert(type == CARD_WIDE || value <= UINT32_MAX);
    // A constant is declared once: it is looked for among those that the
    // entry has.
    for (size_t i = 0; i < code->types_count; i += code->types[i] >> 16) {
        const uint32_t *const declared = &code->types[i];

        if (declared[0] == ((uint32_t)(count + 3) << 16 | CARD_SPIRV_OP_CONSTANT) &&
            declared[1] == code->type[type] && memcmp(declared + 3, words, count * 4) == 0) {
            return declared[2];
        }
    }
    const uint32_t constant = code->next++;

    const uint32_t declaration[4] = {code->type[type], constant, words[0], words[1]};

    card_code_put(code->types, &code->types_count, CARD_CODE_TYPES, CARD_SPIRV_OP_CONSTANT,
                  declaration, 2 + count);
    code->widths[constant] = (uint8_t)type;
    return constant;
}

uint32_t card_code_do(struct card_code *code, enum card_op op, enum card_type type,
                      const uint32_t *values, size_t count)
{
    return card_code_value(code, op, code->type[type], values, count);
}

uint32_t card_code_dot(struct card_code *code, uint32_t a, uint32_t b)
{
    return card_code_value(code, CARD_SPIRV_OP_S_DOT, code->type[CARD_WORD],
                           CARD_CODE_LIST(a, b, CARD_SPIRV_PACKED_VECTOR_FORMAT_4X8_BIT));
}

uint32_t card_code_top(struct card_code *code, uint32_t word)
{
    return card_code_value(code, CARD_SPIRV_OP_EXT_INST, code->type[CARD_WORD],
                           CARD_CODE_LIST(code->library, CARD_SPIRV_GLSL_FIND_U_MSB, word));
}

uint32_t card_code_parameter(struct card_code *code, size_t index)
{
    assert(index < CARD_PARAMETERS);
    if (code->parameters <= index) {
        code->parameters = index + 1;
    }
    const uint32_t at = card_code_value(
        code, CARD_SPIRV_OP_ACCESS_CHAIN, code->argument,
        CARD_CODE_LIST(code->arguments, card_code_number(code, CARD_WORD, index)));

    return card_code_value(code, CARD_SPIRV_OP_LOAD, code->type[CARD_WIDE], CARD_CODE_LIST(at));
}

// One of the three words of a place that a thread is told.
static uint32_t card_code_told(struct card_code *code, uint32_t variable, uint32_t which)
{
    const uint32_t place = card_code_value(code, CARD_SPIRV_OP_LOAD, code->triple,
                                           CARD_CODE_LIST(variable));

    return card_code_value(code, CARD_SPIRV_OP_COMPOSITE_EXTRACT, code->type[CARD_WORD],
                           CARD_CODE_LIST(place, which));
}

uint32_t card_code_thread(struct card_code *code)
{
    return card_code_told(code, code->thread, 0);
}

uint32_t card_code_block(struct card_code *code)
{
    // The blocks of a run are numbered row by row.
    const uint32_t rows = card_code_told(code, code->block, 1);
    const uint32_t before = card_code_do(
        code, CARD_OP_I_MUL, CARD_WORD,
        CARD_CODE_LIST(rows, card_code_number(code, CARD_WORD, CARD_VULKAN_ROW)));

    return card_code_do(code, CARD_OP_I_ADD, CARD_WORD,
                        CARD_CODE_LIST(before, card_code_told(code, code->block, 0)));
}

uint32_t card_code_variable(struct card_code *code, enum card_type type)
{
    const uint32_t variable = code->next++;

    card_code_put(code->variables, &code->variables_count, CARD_CODE_VARIABLES,
                  CARD_SPIRV_OP_VARIABLE,
                  CARD_CODE_LIST(code->variable[type], variable, CARD_SPIRV_CLASS_FUNCTION));
    return variable;
}

uint32_t card_code_get(struct card_code *code, enum card_type type, uint32_t variable)
{
    return card_code_value(code, CARD_SPIRV_OP_LOAD, code->type[type], CARD_CODE_LIST(variable));
}

void card_code_set(struct card_code *code, uint32_t variable, uint32_t value)
{
    card_code_add(code, CARD_SPIRV_OP_STORE, CARD_CODE_LIST(variable, value));
}

// Where a number lies in the memory of the card: a pointer to it.
//
// The entry computes the place itself, in wide numbers, and the chain that
// leads to the number has no index but zero. What a driver makes of the
// index of a chain is its own: NVIDIA's counts the bytes that it comes to
// in 32 bits, also where the index is a wide number, and so reaches no
// further than 4 GiB after the address.
static uint32_t card_code_at(struct card_code *code, enum card_type type, uint32_t address,
                             uint32_t index)
{
    const bool word = card_code_is(code, index, CARD_WORD);

    assert(card_code_is(code, address, CARD_WIDE));
    assert(word || card_code_is(code, index, CARD_WIDE));
    const uint32_t zero = card_code_number(code, CARD_WORD, 0);
    const uint32_t bytes = card_code_number(code, CARD_WIDE, card_code_bytes(type));
    const uint32_t wide = word ? card_code_do(code, CARD_OP_U_CONVERT, CARD_WIDE, &index, 1)
                               : index;
    const uint32_t after = card_code_do(code, CARD_OP_I_MUL, CARD_WIDE,
                                        CARD_CODE_LIST(wide, bytes));
    const uint32_t at = card_code_do(code, CARD_OP_I_ADD, CARD_WIDE,
                                     CARD_CODE_LIST(address, after));
    const uint32_t memory = card_code_value(code, CARD_SPIRV_OP_CONVERT_U_TO_PTR,
                                            code->memory[type], CARD_CODE_LIST(at));

    return card_code_value(code, CARD_SPIRV_OP_ACCESS_CHAIN, code->number[type],
                           CARD_CODE_LIST(memory, zero, zero));
}

uint32_t card_code_load(struct card_code *code, enum card_type type, uint32_t address,
                        uint32_t index)
{
    const uint32_t bytes = card_code_bytes(type);
    const uint32_t at = card_code_at(code, type, address, index);

    return card_code_value(code, CARD_SPIRV_OP_LOAD, code->type[type],
                           CARD_CODE_LIST(at, CARD_SPIRV_ACCESS_ALIGNED, bytes));
}

void card_code_store(struct card_code *code, enum card_type type, uint32_t address,
                     uint32_t index, uint32_t value)
{
    const uint32_t bytes = card_code_bytes(type);
    const uint32_t at = card_code_at(code, type, address, index);

    card_code_add(code, CARD_SPIRV_OP_STORE,
                  CARD_CODE_LIST(at, value, CARD_SPIRV_ACCESS_ALIGNED, bytes));
}

uint32_t card_code_shared(struct card_code *code, size_t words)
{
    assert(words >= 1 && words <= CARD_SHARED / 4 - code->shared);
    code->shared += words;
    const uint32_t array = card_code_type(
        code, CARD_SPIRV_OP_TYPE_ARRAY,
        CARD_CODE_LIST(code->type[CARD_WORD], card_code_number(code, CARD_WORD, words)));

    return card_code_global(code,
                            card_code_type(code, CARD_SPIRV_OP_TYPE_POINTER,
                                           CARD_CODE_LIST(CARD_SPIRV_CLASS_WORKGROUP, array)),
                            CARD_SPIRV_CLASS_WORKGROUP);
}

uint32_t card_code_shared_load(struct card_code *code, uint32_t shared, uint32_t index)
{
    const uint32_t at = card_code_value(code, CARD_SPIRV_OP_ACCESS_CHAIN, code->shared_word,
                                        CARD_CODE_LIST(shared, index));

    return card_code_value(code, CARD_SPIRV_OP_LOAD, code->type[CARD_WORD], CARD_CODE_LIST(at));
}

void card_code_shared_store(struct card_code *code, uint32_t shared, uint32_t index,
                            uint32_t value)
{
    const uint32_t at = card_code_value(code, CARD_SPIRV_OP_ACCESS_CHAIN, code->shared_word,
                                        CARD_CODE_LIST(shared, index));

    card_code_add(code, CARD_SPIRV_OP_STORE, CARD_CODE_LIST(at, value));
}

void card_code_barrier(struct card_code *code)
{
    const uint32_t of_block = card_code_number(code, CARD_WORD, CARD_SPIRV_SCOPE_WORKGROUP);

    const uint32_t of_shared = card_code_number(code, CARD_WORD, CARD_SPIRV_SEMANTICS_OF_SHARED);

    card_code_add(code, CARD_SPIRV_OP_CONTROL_BARRIER,
                  CARD_CODE_LIST(of_block, of_block, of_shared));
}

// A place of the function that is jumped to, from here on.
static void card_code_place(struct card_code *code, uint32_t place)
{
    card_code_add(code, CARD_SPIRV_OP_LABEL, CARD_CODE_LIST(place));
}

static void card_code_jump(struct card_code *code, uint32_t place)
{
    card_code_add(code, CARD_SPIRV_OP_BRANCH, CARD_CODE_LIST(place));
}

// A loop of SPIR-V has a head, which says where the loop ends and where a
// turn of it does; from there it goes to the condition, then through the
// body to the end of the turn, and back to the head.
void card_code_loop(struct card_code *code)
{
    assert(code->nested < CARD_CODE_NEST);
    struct card_code_nest *const nest = &code->nest[code->nested++];

    *nest = (struct card_code_nest){.loop = true};
    nest->head = code->next++;
    nest->body = code->next++;
    nest->step = code->next++;
    nest->after = code->next++;
    const uint32_t condition = code->next++;

    card_code_jump(code, nest->head);
    card_code_place(code, nest->head);
    card_code_add(code, CARD_SPIRV_OP_LOOP_MERGE, CARD_CODE_LIST(nest->after, nest->step, 0));
    card_code_jump(code, condition);
    card_code_place(code, condition);
}

void card_code_while(struct card_code *code, uint32_t condition)
{
    assert(code->nested != 0);
    struct card_code_nest *const nest = &code->nest[code->nested - 1];

    assert(nest->loop && !nest->tested);
    nest->tested = true;
    card_code_add(code, CARD_SPIRV_OP_BRANCH_CONDITIONAL,
                  CARD_CODE_LIST(condition, nest->body, nest->after));
    card_code_place(code, nest->body);
}

void card_code_if(struct card_code *code, uint32_t condition)
{
    assert(code->nested < CARD_CODE_NEST);
    struct card_code_nest *const nest = &code->nest[code->nested++];

    *nest = (struct card_code_nest){.loop = false};
    nest->body = code->next++;
    nest->after = code->next++;
    card_code_add(code, CARD_SPIRV_OP_SELECTION_MERGE, CARD_CODE_LIST(nest->after, 0));
    card_code_add(code, CARD_SPIRV_OP_BRANCH_CONDITIONAL,
                  CARD_CODE_LIST(condition, nest->body, nest->after));
    card_code_place(code, nest->body);
}

void card_code_end(struct card_code *code)
{
    assert(code->nested != 0);
    const struct card_code_nest *const nest = &code->nest[--code->nested];

    if (nest->loop) {
        assert(nest->tested);
        card_code_jump(code, nest->step);
        card_code_place(code, nest->step);
        card_code_jump(code, nest->head);
    } else {
        card_code_jump(code, nest->after);
    }
    card_code_place(code, nest->after);
}

// One entry is built at a time, in memory that is too much for a stack:
// whoever builds has taken it and gives it back. What keeps two threads
// apart there is made when the memory is first taken. Where no library is
// opened no card builds an entry, and nothing keeps the callers of
// card_words() apart, of whom spirv.h allows one at a time.
static struct card_code card_code_built;

#if defined(CARD_LIBRARIES)
static mtx_t card_code_taken;
static once_flag card_code_lockable = ONCE_FLAG_INIT;

static void card_code_lock(void)
{
    const int made = mtx_init(&card_code_taken, mtx_plain);

    assert(made == thrd_success);
}
#endif

struct card_module card_module_take(const struct card_program *program, const char *entry,
                                    size_t threads)
{
    struct card_code *const code = &card_code_built;

    assert(program->spirv != nullptr);
#if defined(CARD_LIBRARIES)
    call_once(&card_code_lockable, card_code_lock);
    const int taken = mtx_lock(&card_code_taken);

    assert(taken == thrd_success);
#endif
    card_code_begin(code, threads);
    program->spirv(code, entry, threads);
    const size_t count = card_code_finish(code);

    return (struct card_module){code->words, count, code->parameters};
}

void card_module_give(void)
{
#if defined(CARD_LIBRARIES)
    const int given = mtx_unlock(&card_code_taken);

    assert(given == thrd_success);
#endif
}

size_t card_words(const struct card_program *program, const char *entry, size_t threads,
                  uint32_t *words)
{
    assert(threads >= 1 && threads <= CARD_THREADS);
    const struct card_module module = card_module_take(program, entry, threads);

    memcpy(words, module.words, module.count * sizeof module.words[0]);
    card_module_give();
    return module.count;
}
