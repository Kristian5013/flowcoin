# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit.

"""The mutants of the graphics cards for mutate.py: card.c and the numbers
of card.h, changed mechanically.

They are caught by the tests that put drivers of their own under the code,
and libraries of their own where it looks for the drivers of the machine:
no card is needed, and FLOWCOIN_CARDS=0 in the environment leaves those of
the machine alone. The other tests of the suite work with them, and are
told how many to find and of which kinds by FLOWCOIN_CARDS and
FLOWCOIN_CARD_KINDS, see test/check.h."""

import mutate

# The code is the same for every processor.
STAGES = [mutate.RELEASE, mutate.SANITIZERS]
SUITES = "card"
PATH = "engine/card.c"

# The parts of card.c, each from its first line to that of the next. In
# the first the drivers are declared, and no name is put for another there:
# a declaration says the same under any names of its parameters.
DECLARED = "static struct card_vulkan card_vulkan;"
BUILDER = "// An entry in SPIR-V while it is built."
SHARED = "// Notes what a driver answered"
SPIRV = "// The cards of the SPIR-V kind."
LISTED = "struct card_name {"
OFFERED = "size_t card_count(void)"


def pairs(*names):
    """Each name of a pair put for the other."""
    swaps = {}
    for one, other in names:
        swaps[one] = [other]
        swaps[other] = [one]
    return swaps


# One name put for another of its kind, in each part.
NAMES_KINDS = pairs(("CARD_PTX", "CARD_SPIRV"))

NAMES_BUILDER = pairs(
    ("CARD_WORD", "CARD_WIDE"),
    ("CARD_CODE_NOTES", "CARD_CODE_TYPES"),
    ("CARD_CODE_GLOBALS", "CARD_CODE_NEST"),
    ("CARD_SPIRV_OP_LOAD", "CARD_SPIRV_OP_STORE"),
    ("CARD_SPIRV_OP_LOOP_MERGE", "CARD_SPIRV_OP_SELECTION_MERGE"),
    ("CARD_SPIRV_OP_TYPE_ARRAY", "CARD_SPIRV_OP_TYPE_RUNTIME_ARRAY"),
    ("CARD_SPIRV_OP_DECORATE", "CARD_SPIRV_OP_MEMBER_DECORATE"),
    ("CARD_SPIRV_CLASS_INPUT", "CARD_SPIRV_CLASS_WORKGROUP"),
    ("CARD_SPIRV_CLASS_FUNCTION", "CARD_SPIRV_CLASS_PUSH_CONSTANT"),
    ("CARD_SPIRV_DECORATION_BLOCK", "CARD_SPIRV_DECORATION_BUILT_IN"),
    ("CARD_SPIRV_DECORATION_ARRAY_STRIDE", "CARD_SPIRV_DECORATION_OFFSET"),
    ("CARD_SPIRV_BUILT_IN_WORKGROUP_ID", "CARD_SPIRV_BUILT_IN_LOCAL_INVOCATION_ID"),
    ("notes", "types"),
    ("notes_count", "types_count"),
    ("thread", "block"),
    ("arguments", "argument"),
    ("memory", "number"),
    ("nothing", "triple"),
    ("function", "function_type"),
    ("head", "step"),
    ("body", "after"),
    ("a", "b"),
    ("shared", "index"),
    ("of_block", "of_shared"),
    ("true", "false"),
)
NAMES_BUILDER.update({
    "CARD_BOOL": ["CARD_WORD"],
    "CARD_CODE_VARIABLES": ["CARD_CODE_TYPES"],
    "CARD_CODE_FRONT": ["CARD_CODE_HEAD"],
    "CARD_CODE_VALUES": ["CARD_PARAMETERS"],
    "CARD_WORDS": ["CARD_SHARED"],
    "CARD_SPIRV_OP_BRANCH": ["CARD_SPIRV_OP_LABEL"],
    "CARD_SPIRV_CLASS_PHYSICAL_STORAGE_BUFFER": ["CARD_SPIRV_CLASS_WORKGROUP"],
    "variables": ["types"],
    "variables_count": ["types_count"],
    "variable": ["shared_word"],
    "start": ["function"],
    "library": ["function"],
    "place": ["variable"],
    "value": ["variable"],
    "condition": ["place"],
})

NAMES_SHARED = pairs(
    ("card_cuda_enter", "card_cuda_leave"),
    ("module", "function"),
    ("blocks", "threads"),
    ("context", "current"),
    ("offset", "bytes"),
    ("true", "false"),
)
NAMES_SHARED.update({
    "program": ["name"],
    "address": ["bytes"],
    "count": ["parameters"],
    "CARD_THREADS": ["CARD_PARAMETERS"],
})

NAMES_SPIRV = pairs(
    ("CARD_VULKAN_USAGE_TRANSFER_SRC", "CARD_VULKAN_USAGE_TRANSFER_DST"),
    ("CARD_VULKAN_USAGE_STORAGE_BUFFER", "CARD_VULKAN_USAGE_SHADER_DEVICE_ADDRESS"),
    ("CARD_VULKAN_MEMORY_HOST_VISIBLE", "CARD_VULKAN_MEMORY_HOST_CACHED"),
    ("CARD_VULKAN_ERROR_OUT_OF_HOST_MEMORY", "CARD_VULKAN_ERROR_OUT_OF_DEVICE_MEMORY"),
    ("CARD_VULKAN_ACCESS_SHADER_READ", "CARD_VULKAN_ACCESS_SHADER_WRITE"),
    ("CARD_VULKAN_ACCESS_TRANSFER_READ", "CARD_VULKAN_ACCESS_TRANSFER_WRITE"),
    ("CARD_VULKAN_STAGE_COMPUTE_SHADER", "CARD_VULKAN_STAGE_TRANSFER"),
    ("CARD_VULKAN_AT_MAX_COMPUTE_WORK_GROUP_INVOCATIONS",
     "CARD_VULKAN_AT_MAX_COMPUTE_WORK_GROUP_SIZE"),
    ("CARD_VULKAN_AT_VENDOR_ID", "CARD_VULKAN_AT_DEVICE_TYPE"),
    ("CARD_VULKAN_TYPE_VULKAN_1_2_FEATURES", "CARD_VULKAN_TYPE_VULKAN_1_3_FEATURES"),
    ("CARD_VULKAN_TYPE_FEATURES_2", "CARD_VULKAN_TYPE_PROPERTIES_2"),
    ("CARD_VULKAN_SHADER_INT64", "CARD_VULKAN_BUFFER_DEVICE_ADDRESS"),
    ("CARD_RUNS", "CARD_PIECES"),
    ("staging", "staging_memory"),
    ("staged_used", "staged_step"),
    ("commands_used", "pieces_count"),
    ("buffer", "memory"),
    ("pool", "layout"),
    ("device", "physical"),
    ("wanted", "otherwise"),
    ("most", "along"),
    ("rows", "beyond"),
    ("products", "addresses"),
    ("done", "some"),
    ("from", "to"),
    ("true", "false"),
)
NAMES_SPIRV.update({
    "CARD_VULKAN_SHADER_INTEGER_DOT_PRODUCT": ["CARD_VULKAN_SHADER_INT64"],
    "CARD_VULKAN_MEMORY_DEVICE_LOCAL": ["CARD_VULKAN_MEMORY_HOST_VISIBLE"],
    "CARD_VULKAN_MEMORY_PROTECTED": ["CARD_VULKAN_MEMORY_DEVICE_LOCAL"],
    "CARD_VULKAN_SHADER_STAGE_COMPUTE": ["CARD_VULKAN_STAGE_COMPUTE_SHADER"],
    "CARD_VULKAN_AT_DEVICE_NAME": ["CARD_VULKAN_AT_DEVICE_TYPE"],
    "CARD_VULKAN_AT_NON_COHERENT_ATOM_SIZE": ["CARD_VULKAN_AT_MAX_COMPUTE_WORK_GROUP_SIZE"],
    "CARD_THREADS": ["CARD_VULKAN_THREADS_LEAST"],
    "CARD_STAGING": ["CARD_VULKAN_ROW"],
    "features": ["addresses"],
    "queue": ["device"],
    "staged": ["staging"],
    "piece_most": ["bytes"],
    "room": ["bytes"],
    "which": ["pieces_count"],
    "count": ["threads"],
    "made": ["module"],
})

NAMES_LISTED = pairs(
    ("CARD_CUDA", "CARD_VULKAN"),
    ("CARD_CUDA_GENERATION", "CARD_CUDA_REVISION"),
    ("CARD_GENERATION", "CARD_REVISION"),
    ("generation", "revision"),
    ("card_cuda_names", "card_vulkan_names"),
    ("CARD_PTX", "CARD_SPIRV"),
    ("CARD_VULKAN_AT_API_VERSION", "CARD_VULKAN_AT_DEVICE_TYPE"),
    ("CARD_VULKAN_AT_MAX_COMPUTE_WORK_GROUP_INVOCATIONS",
     "CARD_VULKAN_AT_MAX_COMPUTE_WORK_GROUP_SIZE"),
    ("CARD_VULKAN_TYPE_VULKAN_1_2_FEATURES", "CARD_VULKAN_TYPE_VULKAN_1_3_FEATURES"),
    ("CARD_VULKAN_TYPE_FEATURES_2", "CARD_VULKAN_TYPE_PROPERTIES_2"),
    ("CARD_VULKAN_SHADER_INT64", "CARD_VULKAN_BUFFER_DEVICE_ADDRESS"),
    ("version", "kind"),
    ("most", "along"),
    ("products", "addresses"),
    ("properties", "more"),
    ("true", "false"),
)
NAMES_LISTED.update({
    "CARD_VULKAN_SHADER_INTEGER_DOT_PRODUCT": ["CARD_VULKAN_SHADER_INT64"],
    "CARD_VULKAN_AT_NON_COHERENT_ATOM_SIZE": ["CARD_VULKAN_AT_MAX_COMPUTE_WORK_GROUP_SIZE"],
    "CARD_VULKAN_TYPE_ID_PROPERTIES": ["CARD_VULKAN_TYPE_PROPERTIES_2"],
    "CARD_SOFTWARE": ["CARD_SPIRV"],
    "CARD_DEVICES": ["CARD_VULKAN_FAMILIES"],
    "features": ["addresses"],
    "ordinal": ["devices"],
    "count": ["card_devices_count"],
    "step": ["version"],
})

NAMES_OFFERED = pairs(
    ("CARD_PTX", "CARD_SPIRV"),
    ("CARD_BLOCKS", "CARD_THREADS"),
    ("blocks", "threads"),
    ("at", "bytes"),
    ("true", "false"),
)
NAMES_OFFERED.update({
    "CARD_PARAMETERS": ["CARD_RUNS"],
    "address": ["bytes"],
    "count": ["threads"],
})

# The mutants that change nothing, and why, part by part. First the
# reasons that several of them share.
NO_BIT = "the two have no bit in common, and either operation joins such alike"
BY_ZERO = "a shift by no bits is none in either direction"
LONGER = "the array is longer by what nothing reads or writes"
SAME_SIZE = "every element of the array is as long as the first"
EQUAL = "of two that are equal either is the smaller"
INSTRUCTION = "the number of an instruction is below 65536, and its length lies above that"
HEAD = "what a module begins with comes to 51 words at most, below either limit"
FRONT = ("each part before the function keeps within its room, and of the room that the"
         " module begins in six words stay free: they end below the front")
LOCKED = ("the lock is made when an entry is first built, and no test has a way to make the"
          " C library refuse it")
POPPED = "the context that the driver takes off the thread is the one that it has just made"
NAMED = "a name of either driver is as long as one of the other"

EQUIVALENT_DECLARED = [
    ("CARD_VULKAN_PROPERTIES_BYTES = 824,", "824 -> 823",
     "the bytes are aligned to eight, so the structure is as long without the last of them,"
     " which nothing reads"),
    ("CARD_VULKAN_FLAGS = 55,", "55 -> 56",
     "the structure holds a pointer, so it ends at a multiple of eight bytes, which one flag"
     " more fills"),
    ("uint8_t local[8];", "8 -> 7",
     "the number behind these bytes is aligned to four and stays where it is"),
    ("CARD_VULKAN_VERSION_1_3 = 1u << 22 | 3u << 12,", "| -> ^", NO_BIT),
    ("CARD_VULKAN_MEMORY_DEVICE_LOCAL = 1u << 0,", "<< -> >>", BY_ZERO),
    ("CARD_VULKAN_USAGE_TRANSFER_SRC = 1u << 0,", "<< -> >>", BY_ZERO),
    ("CARD_VULKAN_COMMANDS_ONE_TIME_SUBMIT = 1u << 0,", "<< -> >>", BY_ZERO),
]

EQUIVALENT_KINDS = [
    ("static atomic_uint card_kinds = CARD_PTX | CARD_SPIRV;", "| -> ^", NO_BIT),
]

EQUIVALENT_BUILDER = [
    ("uint32_t notes[CARD_CODE_NOTES];", "CARD_CODE_NOTES -> CARD_CODE_TYPES", LONGER),
    ("uint32_t variables[CARD_CODE_VARIABLES];", "CARD_CODE_VARIABLES -> CARD_CODE_TYPES",
     LONGER),
    ("uint32_t type[3];", "3 -> 4", LONGER),
    ("uint32_t memory[3];", "3 -> 4", LONGER),
    ("uint32_t number[3];", "3 -> 4", LONGER),
    ("uint32_t variable[3];", "3 -> 4", LONGER),
    ("struct card_code_nest nest[CARD_CODE_NEST];", "CARD_CODE_NEST -> CARD_CODE_GLOBALS",
     LONGER),
    ("CARD_SPIRV_SEMANTICS_OF_SHARED = 0x8 | 0x100,", "| -> ^", NO_BIT),
    ("words[(*count)++] = (uint32_t)(operands_count + 1) << 16 | instruction;", "| -> ^",
     INSTRUCTION),
    ("uint32_t all[2 + CARD_CODE_VALUES] = {type, code->next++};", "2 -> 3", LONGER),
    ("uint32_t all[2 + CARD_CODE_VALUES] = {type, code->next++};",
     "CARD_CODE_VALUES -> CARD_PARAMETERS", LONGER),
    ("uint32_t all[1 + CARD_PARAMETERS] = {code->next++};", "1 -> 2", LONGER),
    ("assert(count <= CARD_PARAMETERS);", "removed",
     "the types are declared by the builder alone, none with more members than a program has"
     " parameters", "card_code_type"),
    ("card_code_put(code->notes, &code->notes_count, CARD_CODE_NOTES,",
     "CARD_CODE_NOTES -> CARD_CODE_TYPES",
     "what an entry says about its numbers is the same 115 words in every entry, below either"
     " limit"),
    ("uint32_t list[4 + CARD_CODE_GLOBALS];", "4 -> 5", LONGER),
    ("for (size_t i = 0; i < sizeof needs / sizeof needs[0]; i++) {", "0 -> 1 #2", SAME_SIZE),
    ("card_code_put(words, &count, CARD_CODE_FRONT, CARD_SPIRV_OP_CAPABILITY,",
     "CARD_CODE_FRONT -> CARD_CODE_HEAD", HEAD),
    ("card_code_put(words, &count, CARD_CODE_FRONT, CARD_SPIRV_OP_EXT_INST_IMPORT,",
     "CARD_CODE_FRONT -> CARD_CODE_HEAD", HEAD),
    ("card_code_put(words, &count, CARD_CODE_FRONT, CARD_SPIRV_OP_MEMORY_MODEL,",
     "CARD_CODE_FRONT -> CARD_CODE_HEAD", HEAD),
    ("card_code_put(words, &count, CARD_CODE_FRONT, CARD_SPIRV_OP_ENTRY_POINT,",
     "CARD_CODE_FRONT -> CARD_CODE_HEAD", HEAD),
    ("card_code_put(words, &count, CARD_CODE_FRONT, CARD_SPIRV_OP_EXECUTION_MODE,",
     "CARD_CODE_FRONT -> CARD_CODE_HEAD", HEAD),
    ("* sizeof words[0]);", "0 -> 1", SAME_SIZE),
    ("assert(count <= CARD_CODE_FRONT);", "<= -> <", FRONT),
    ("assert(count <= CARD_CODE_FRONT);", "removed", FRONT),
    ("const uint32_t words[2] = {(uint32_t)value, (uint32_t)(value >> 32)};", "2 -> 3", LONGER),
    ("if (declared[0] == ((uint32_t)(count + 3) << 16 | CARD_SPIRV_OP_CONSTANT) &&", "| -> ^",
     INSTRUCTION),
    ("const uint32_t declaration[4] = {code->type[type], constant, words[0], words[1]};",
     "4 -> 5", LONGER),
    ("assert(made == thrd_success);", "removed", LOCKED),
    ("call_once(&card_code_lockable, card_code_lock);", "removed",
     "with the C library that the tests run on, a lock of zeros is one that has been made"),
    ("assert(taken == thrd_success);", "removed", LOCKED),
    ("assert(given == thrd_success);", "removed", LOCKED),
]

EQUIVALENT_SHARED = [
    ("if (card_cuda.context_pop(&current) != 0) {", "current -> context", POPPED,
     "card_cuda_open"),
    ("card->context = context;", "context -> current #2", POPPED, "card_cuda_open"),
    ("for (size_t i = 0; i < count; i++) {", "count -> parameters",
     "the assert before the loop has the two equal", "card_cuda_prepare"),
]

EQUIVALENT_SPIRV = [
    ("(memory->types[i].flags & (wanted | CARD_VULKAN_MEMORY_PROTECTED)) == wanted) {",
     "| -> ^", "nothing asks for memory that is kept from the processor's side of the driver"),
    ("CARD_VULKAN_USAGE_TRANSFER_SRC | CARD_VULKAN_USAGE_TRANSFER_DST", "| -> ^", NO_BIT),
    ("CARD_VULKAN_MEMORY_HOST_VISIBLE | CARD_VULKAN_MEMORY_HOST_CACHED,", "| -> ^", NO_BIT),
    ("card->threads = most < along ? most : along;", "< -> <=", EQUAL),
    ("if (card->threads > CARD_THREADS) {", "> -> >=",
     "as many threads as the most are set to as many"),
    ("sizeof card->staged_step);", "staged_step -> staged_used",
     "the two numbers are of one type"),
    (".from = CARD_VULKAN_ACCESS_SHADER_WRITE | CARD_VULKAN_ACCESS_TRANSFER_WRITE,", "| -> ^",
     NO_BIT),
    (".to = CARD_VULKAN_ACCESS_SHADER_READ | CARD_VULKAN_ACCESS_SHADER_WRITE |", "| -> ^",
     NO_BIT),
    ("CARD_VULKAN_ACCESS_TRANSFER_READ | CARD_VULKAN_ACCESS_TRANSFER_WRITE,", "| -> ^", NO_BIT),
    ("CARD_VULKAN_STAGE_COMPUTE_SHADER | CARD_VULKAN_STAGE_TRANSFER,", "| -> ^", NO_BIT),
    ("CARD_VULKAN_USAGE_STORAGE_BUFFER | CARD_VULKAN_USAGE_SHADER_DEVICE_ADDRESS,", "| -> ^",
     NO_BIT),
    ("if (memory.address >= one->address && memory.address - one->address <= one->bytes &&",
     "<= -> <",
     "a part that is copied has a byte at least, so one that begins where a piece ends fails"
     " the condition after this one"),
    ("const size_t some = bytes - done < room ? bytes - done : room;", "< -> <=", EQUAL),
    ("info.bytes = card_code_build(code, program, name, threads) * sizeof code->words[0];",
     "0 -> 1", SAME_SIZE),
]

EQUIVALENT_LISTED = [
    ("void *const library = dlopen(CARD_CUDA, RTLD_NOW | RTLD_LOCAL);", "| -> ^", NO_BIT),
    ("void *const library = dlopen(CARD_VULKAN, RTLD_NOW | RTLD_LOCAL);", "| -> ^", NO_BIT),
    ("card_bind(library, card_cuda_names, sizeof card_cuda_names / sizeof card_cuda_names[0],",
     "0 -> 1", SAME_SIZE),
    ("card_bind(library, card_cuda_names, sizeof card_cuda_names / sizeof card_cuda_names[0],",
     "card_cuda_names -> card_vulkan_names #3", NAMED),
    ("sizeof card_vulkan_names / sizeof card_vulkan_names[0], &card_vulkan)) {", "0 -> 1",
     SAME_SIZE),
    ("sizeof card_vulkan_names / sizeof card_vulkan_names[0], &card_vulkan)) {",
     "card_vulkan_names -> card_cuda_names #2", NAMED),
]

EQUIVALENT_OFFERED = [
    ("*card = (struct card){0};", "0 -> 1",
     "a card begins with its name, whose first byte whatever opens the card writes, and a"
     " card that does not open is cleared once more", "bool card_open", 1),
    ("memcpy(words, code->words, count * sizeof code->words[0]);", "0 -> 1", SAME_SIZE),
]

EQUIVALENT_HEADER = [
    ("CARD_PTX = 1u << 0,", "<< -> >>", BY_ZERO),
]

mutate.mechanical(PATH, STAGES, SUITES, {}, EQUIVALENT_DECLARED, end=DECLARED)
mutate.mechanical(PATH, STAGES, SUITES, NAMES_KINDS, EQUIVALENT_KINDS, begin=DECLARED,
                  end=BUILDER)
mutate.mechanical(PATH, STAGES, SUITES, NAMES_BUILDER, EQUIVALENT_BUILDER, begin=BUILDER,
                  end=SHARED)
mutate.mechanical(PATH, STAGES, SUITES, NAMES_SHARED, EQUIVALENT_SHARED, begin=SHARED,
                  end=SPIRV)
mutate.mechanical(PATH, STAGES, SUITES, NAMES_SPIRV, EQUIVALENT_SPIRV, begin=SPIRV, end=LISTED)
mutate.mechanical(PATH, STAGES, SUITES, NAMES_LISTED, EQUIVALENT_LISTED, begin=LISTED,
                  end=OFFERED)
mutate.mechanical(PATH, STAGES, SUITES, NAMES_OFFERED, EQUIVALENT_OFFERED, begin=OFFERED)
mutate.mechanical("engine/card.h", STAGES, SUITES, {}, EQUIVALENT_HEADER)
