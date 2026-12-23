// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "engine/card.h"

#include <assert.h>
#include <stdatomic.h>
#include <stdbit.h>
#include <string.h>

// The cards of a kind are reached through a library: those of the PTX kind
// through CUDA, the library of NVIDIA's driver, and those of the SPIR-V
// kind through the loader of Vulkan, which hands every call on to the
// driver of the card that it is for. Neither is linked. A library is
// opened while the program runs, and its functions are found by their
// names. They are declared here, with the structures that they take, so no
// header of a vendor or of Vulkan is needed.
//
// That takes an operating system whose way of opening a library is
// written here, which is Linux. It takes a processor that orders the
// bytes of a number as the cards do, the lowest first, because numbers go
// to a card and come from it as the bytes that they are. And it takes
// addresses of 64 bits, which is what the structures of Vulkan are
// declared for below.
#if defined(__linux__) && __STDC_ENDIAN_NATIVE__ == __STDC_ENDIAN_LITTLE__ &&                 \
    UINTPTR_MAX == UINT64_MAX
#define CARD_LIBRARIES
#define CARD_CUDA "libcuda.so.1"
#define CARD_VULKAN "libvulkan.so.1"
#include <dlfcn.h>
#include <threads.h>
#endif

// The functions of CUDA. What they return is zero, or the number of an
// error. A device, a context, a module and a function are known by what
// the driver gives out for them.
struct card_cuda {
    int (*init)(unsigned flags);
    int (*device_count)(int *count);
    int (*device)(int *device, int ordinal);
    int (*device_name)(char *name, int bytes, int device);
    int (*device_bytes)(size_t *bytes, int device);
    int (*device_attribute)(int *value, int attribute, int device);
    int (*device_id)(uint8_t *id, int device);
    int (*context_create)(void **context, unsigned flags, int device);
    int (*context_destroy)(void *context);
    int (*context_push)(void *context);
    int (*context_pop)(void **context);
    int (*context_wait)(void);
    int (*module_load)(void **module, const void *image, unsigned options, int *names,
                       void **values);
    int (*module_function)(void **function, void *module, const char *name);
    int (*function_parameters)(void *function, size_t *count);
    int (*function_parameter)(void *function, size_t index, size_t *offset, size_t *bytes);
    int (*allocate)(uint64_t *address, size_t bytes);
    int (*free)(uint64_t address);
    int (*write)(uint64_t to, const void *from, size_t bytes);
    int (*read)(void *to, uint64_t from, size_t bytes);
    int (*launch)(void *function, unsigned grid_x, unsigned grid_y, unsigned grid_z,
                  unsigned block_x, unsigned block_y, unsigned block_z, unsigned shared_bytes,
                  void *stream, void **parameters, void **extra);
};

enum : int {
    // The error of an allocation for which the card has no room.
    CARD_CUDA_NO_MEMORY = 2,
    // The attributes of a device that say which generation it is of, and
    // what they are for the RTX 50 series.
    CARD_CUDA_GENERATION = 75,
    CARD_CUDA_REVISION = 76,
    CARD_GENERATION = 12,
    CARD_REVISION = 0,
};

static struct card_cuda card_cuda;

// Vulkan. Its structures are declared as it lays them out where an address
// has 64 bits, under names of this file; whatever it knows by a handle is
// a pointer here. Most structures begin with the number of their kind and
// with a pointer to a structure that adds to them.

struct card_vulkan_application {
    uint32_t type;
    const void *next;
    const char *name;
    uint32_t version;
    const char *engine;
    uint32_t engine_version;
    uint32_t api;
};

struct card_vulkan_instance_info {
    uint32_t type;
    const void *next;
    uint32_t flags;
    const struct card_vulkan_application *application;
    uint32_t layers_count;
    const char *const *layers;
    uint32_t extensions_count;
    const char *const *extensions;
};

enum : size_t {
    // The bytes of what a device says of itself, a structure of some
    // hundred members, and where in it the few lie that are read: the
    // version of Vulkan, what kind of device it is, its name, the most
    // threads of a block and the most along its first dimension, and the
    // step in which the processor's writes to mapped memory are noted.
    CARD_VULKAN_PROPERTIES_BYTES = 824,
    CARD_VULKAN_AT_API_VERSION = 0,
    CARD_VULKAN_AT_VENDOR_ID = 8,
    CARD_VULKAN_AT_DEVICE_TYPE = 16,
    CARD_VULKAN_AT_DEVICE_NAME = 20,
    CARD_VULKAN_AT_MAX_COMPUTE_WORK_GROUP_INVOCATIONS = 528,
    CARD_VULKAN_AT_MAX_COMPUTE_WORK_GROUP_SIZE = 532,
    CARD_VULKAN_AT_NON_COHERENT_ATOM_SIZE = 792,
    // The features of a device are flags in three structures, of which
    // the longest has this many, and the three that are asked for: numbers
    // of 64 bits in the first structure, memory by its address in the one
    // of version 1.2, the product of bytes in that of 1.3.
    CARD_VULKAN_FLAGS = 55,
    CARD_VULKAN_SHADER_INT64 = 40,
    CARD_VULKAN_BUFFER_DEVICE_ADDRESS = 38,
    CARD_VULKAN_SHADER_INTEGER_DOT_PRODUCT = 13,
    // The bytes by which a device is known to every driver that reaches
    // it.
    CARD_ID_BYTES = 16,
    // The families of queues of a device that are looked at.
    CARD_VULKAN_FAMILIES = 16,
};

struct card_vulkan_properties {
    alignas(uint64_t) uint8_t bytes[CARD_VULKAN_PROPERTIES_BYTES];
};

struct card_vulkan_properties2 {
    uint32_t type;
    void *next;
    struct card_vulkan_properties properties;
};

// Added to the properties: the bytes that the device is known by.
struct card_vulkan_id {
    uint32_t type;
    void *next;
    uint8_t device[CARD_ID_BYTES];
    uint8_t driver[CARD_ID_BYTES];
    uint8_t local[8];
    uint32_t mask;
    uint32_t local_valid;
};

// Added to the properties: the bytes of the largest buffer.
struct card_vulkan_largest {
    uint32_t type;
    void *next;
    uint64_t bytes;
};

// Each of the three structures of features is no longer than this one.
struct card_vulkan_features {
    uint32_t type;
    void *next;
    uint32_t flags[CARD_VULKAN_FLAGS];
};

struct card_vulkan_family {
    uint32_t flags;
    uint32_t count;
    uint32_t timestamp_bits;
    uint32_t granularity[3];
};

struct card_vulkan_memory {
    uint32_t types_count;
    struct {
        uint32_t flags;
        uint32_t heap;
    } types[32];
    uint32_t heaps_count;
    struct {
        uint64_t bytes;
        uint32_t flags;
    } heaps[16];
};

struct card_vulkan_queue_info {
    uint32_t type;
    const void *next;
    uint32_t flags;
    uint32_t family;
    uint32_t count;
    const float *priorities;
};

struct card_vulkan_device_info {
    uint32_t type;
    const void *next;
    uint32_t flags;
    uint32_t queues_count;
    const struct card_vulkan_queue_info *queues;
    uint32_t layers_count;
    const char *const *layers;
    uint32_t extensions_count;
    const char *const *extensions;
    const void *features;
};

struct card_vulkan_pool_info {
    uint32_t type;
    const void *next;
    uint32_t flags;
    uint32_t family;
};

struct card_vulkan_commands_info {
    uint32_t type;
    const void *next;
    void *pool;
    uint32_t level;
    uint32_t count;
};

struct card_vulkan_begin_info {
    uint32_t type;
    const void *next;
    uint32_t flags;
    const void *inheritance;
};

struct card_vulkan_submit {
    uint32_t type;
    const void *next;
    uint32_t waits_count;
    const void *waits;
    const uint32_t *wait_stages;
    uint32_t commands_count;
    void *const *commands;
    uint32_t signals_count;
    const void *signals;
};

struct card_vulkan_buffer_info {
    uint32_t type;
    const void *next;
    uint32_t flags;
    uint64_t bytes;
    uint32_t usage;
    uint32_t sharing;
    uint32_t families_count;
    const uint32_t *families;
};

struct card_vulkan_requirements {
    uint64_t bytes;
    uint64_t alignment;
    uint32_t types;
};

struct card_vulkan_allocate_info {
    uint32_t type;
    const void *next;
    uint64_t bytes;
    uint32_t memory_type;
};

// Added to an allocation: flags of the memory.
struct card_vulkan_allocate_flags {
    uint32_t type;
    const void *next;
    uint32_t flags;
    uint32_t devices;
};

struct card_vulkan_address_info {
    uint32_t type;
    const void *next;
    void *buffer;
};

struct card_vulkan_range {
    uint32_t type;
    const void *next;
    void *memory;
    uint64_t offset;
    uint64_t bytes;
};

struct card_vulkan_module_info {
    uint32_t type;
    const void *next;
    uint32_t flags;
    size_t bytes;
    const uint32_t *words;
};

struct card_vulkan_constants {
    uint32_t stages;
    uint32_t offset;
    uint32_t bytes;
};

struct card_vulkan_layout_info {
    uint32_t type;
    const void *next;
    uint32_t flags;
    uint32_t sets_count;
    const void *sets;
    uint32_t constants_count;
    const struct card_vulkan_constants *constants;
};

struct card_vulkan_stage {
    uint32_t type;
    const void *next;
    uint32_t flags;
    uint32_t stage;
    void *module;
    const char *name;
    const void *specialization;
};

struct card_vulkan_pipeline_info {
    uint32_t type;
    const void *next;
    uint32_t flags;
    struct card_vulkan_stage stage;
    void *layout;
    void *base;
    int32_t base_index;
};

struct card_vulkan_copy {
    uint64_t from;
    uint64_t to;
    uint64_t bytes;
};

struct card_vulkan_barrier {
    uint32_t type;
    const void *next;
    uint32_t from;
    uint32_t to;
};

static_assert(sizeof(struct card_vulkan_application) == 48);
static_assert(sizeof(struct card_vulkan_instance_info) == 64);
static_assert(sizeof(struct card_vulkan_properties2) == 840);
static_assert(sizeof(struct card_vulkan_id) == 64);
static_assert(sizeof(struct card_vulkan_largest) == 24);
static_assert(sizeof(struct card_vulkan_features) == 240);
static_assert(sizeof(struct card_vulkan_family) == 24);
static_assert(sizeof(struct card_vulkan_memory) == 520);
static_assert(sizeof(struct card_vulkan_queue_info) == 40);
static_assert(sizeof(struct card_vulkan_device_info) == 72);
static_assert(sizeof(struct card_vulkan_pool_info) == 24);
static_assert(sizeof(struct card_vulkan_commands_info) == 32);
static_assert(sizeof(struct card_vulkan_begin_info) == 32);
static_assert(sizeof(struct card_vulkan_submit) == 72);
static_assert(sizeof(struct card_vulkan_buffer_info) == 56);
static_assert(sizeof(struct card_vulkan_requirements) == 24);
static_assert(sizeof(struct card_vulkan_allocate_info) == 32);
static_assert(sizeof(struct card_vulkan_allocate_flags) == 24);
static_assert(sizeof(struct card_vulkan_address_info) == 24);
static_assert(sizeof(struct card_vulkan_range) == 40);
static_assert(sizeof(struct card_vulkan_module_info) == 40);
static_assert(sizeof(struct card_vulkan_constants) == 12);
static_assert(sizeof(struct card_vulkan_layout_info) == 48);
static_assert(sizeof(struct card_vulkan_stage) == 48);
static_assert(sizeof(struct card_vulkan_pipeline_info) == 96);
static_assert(sizeof(struct card_vulkan_copy) == 24);
static_assert(sizeof(struct card_vulkan_barrier) == 24);

// The functions of Vulkan. Those that return a number return zero, a
// number above it for what is no error, or one below it for an error. No
// function is given an allocator of the caller's.
struct card_vulkan {
    int (*instance_create)(const struct card_vulkan_instance_info *info, const void *allocator,
                           void **instance);
    int (*devices)(void *instance, uint32_t *count, void **devices);
    void (*device_properties)(void *physical, struct card_vulkan_properties *properties);
    void (*device_properties2)(void *physical, struct card_vulkan_properties2 *properties);
    void (*device_features)(void *physical, struct card_vulkan_features *features);
    void (*device_families)(void *physical, uint32_t *count,
                            struct card_vulkan_family *families);
    void (*device_memory)(void *physical, struct card_vulkan_memory *memory);
    int (*device_create)(void *physical, const struct card_vulkan_device_info *info,
                         const void *allocator, void **device);
    void (*device_destroy)(void *device, const void *allocator);
    void (*device_queue)(void *device, uint32_t family, uint32_t index, void **queue);
    int (*device_wait)(void *device);
    int (*queue_wait)(void *queue);
    int (*queue_submit)(void *queue, uint32_t count, const struct card_vulkan_submit *submits,
                        void *fence);
    int (*pool_create)(void *device, const struct card_vulkan_pool_info *info,
                       const void *allocator, void **pool);
    void (*pool_destroy)(void *device, void *pool, const void *allocator);
    int (*commands_allocate)(void *device, const struct card_vulkan_commands_info *info,
                             void **commands);
    int (*commands_begin)(void *commands, const struct card_vulkan_begin_info *info);
    int (*commands_end)(void *commands);
    int (*buffer_create)(void *device, const struct card_vulkan_buffer_info *info,
                         const void *allocator, void **buffer);
    void (*buffer_destroy)(void *device, void *buffer, const void *allocator);
    void (*buffer_requirements)(void *device, void *buffer,
                                struct card_vulkan_requirements *requirements);
    int (*memory_allocate)(void *device, const struct card_vulkan_allocate_info *info,
                           const void *allocator, void **memory);
    void (*memory_free)(void *device, void *memory, const void *allocator);
    int (*buffer_bind)(void *device, void *buffer, void *memory, uint64_t offset);
    uint64_t (*buffer_address)(void *device, const struct card_vulkan_address_info *info);
    int (*memory_map)(void *device, void *memory, uint64_t offset, uint64_t bytes,
                      uint32_t flags, void **mapped);
    int (*memory_flush)(void *device, uint32_t count, const struct card_vulkan_range *ranges);
    int (*memory_invalidate)(void *device, uint32_t count,
                             const struct card_vulkan_range *ranges);
    int (*module_create)(void *device, const struct card_vulkan_module_info *info,
                         const void *allocator, void **module);
    void (*module_destroy)(void *device, void *module, const void *allocator);
    int (*layout_create)(void *device, const struct card_vulkan_layout_info *info,
                         const void *allocator, void **layout);
    void (*layout_destroy)(void *device, void *layout, const void *allocator);
    int (*pipeline_create)(void *device, void *cache, uint32_t count,
                           const struct card_vulkan_pipeline_info *infos,
                           const void *allocator, void **pipelines);
    void (*pipeline_destroy)(void *device, void *pipeline, const void *allocator);
    void (*bind)(void *commands, uint32_t point, void *pipeline);
    void (*push)(void *commands, void *layout, uint32_t stages, uint32_t offset,
                 uint32_t bytes, const void *values);
    void (*dispatch)(void *commands, uint32_t first_x, uint32_t first_y, uint32_t first_z,
                     uint32_t count_x, uint32_t count_y, uint32_t count_z);
    void (*copy)(void *commands, void *from, void *to, uint32_t count,
                 const struct card_vulkan_copy *regions);
    void (*barrier)(void *commands, uint32_t from_stages, uint32_t to_stages, uint32_t flags,
                    uint32_t count, const struct card_vulkan_barrier *barriers,
                    uint32_t buffers_count, const void *buffers, uint32_t images_count,
                    const void *images);
};

// The numbers of Vulkan, under the names that it has for them.

enum : int {
    // More devices than were asked for, which is no error; and the errors
    // of an allocation for which there is no room, beside the card or on
    // it.
    CARD_VULKAN_INCOMPLETE = 5,
    CARD_VULKAN_ERROR_OUT_OF_HOST_MEMORY = -1,
    CARD_VULKAN_ERROR_OUT_OF_DEVICE_MEMORY = -2,
};

enum : uint32_t {
    // Version 1.3 as Vulkan writes a version, and how far up in such a
    // number the bits begin that are zero for Vulkan itself.
    CARD_VULKAN_VERSION_1_3 = 1u << 22 | 3u << 12,
    CARD_VULKAN_VERSION_VARIANT = 29,

    // The kinds of structure.
    CARD_VULKAN_TYPE_APPLICATION_INFO = 0,
    CARD_VULKAN_TYPE_INSTANCE_CREATE_INFO = 1,
    CARD_VULKAN_TYPE_DEVICE_QUEUE_CREATE_INFO = 2,
    CARD_VULKAN_TYPE_DEVICE_CREATE_INFO = 3,
    CARD_VULKAN_TYPE_SUBMIT_INFO = 4,
    CARD_VULKAN_TYPE_MEMORY_ALLOCATE_INFO = 5,
    CARD_VULKAN_TYPE_MAPPED_MEMORY_RANGE = 6,
    CARD_VULKAN_TYPE_BUFFER_CREATE_INFO = 12,
    CARD_VULKAN_TYPE_SHADER_MODULE_CREATE_INFO = 16,
    CARD_VULKAN_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO = 18,
    CARD_VULKAN_TYPE_COMPUTE_PIPELINE_CREATE_INFO = 29,
    CARD_VULKAN_TYPE_PIPELINE_LAYOUT_CREATE_INFO = 30,
    CARD_VULKAN_TYPE_COMMAND_POOL_CREATE_INFO = 39,
    CARD_VULKAN_TYPE_COMMAND_BUFFER_ALLOCATE_INFO = 40,
    CARD_VULKAN_TYPE_COMMAND_BUFFER_BEGIN_INFO = 42,
    CARD_VULKAN_TYPE_MEMORY_BARRIER = 46,
    CARD_VULKAN_TYPE_VULKAN_1_2_FEATURES = 51,
    CARD_VULKAN_TYPE_VULKAN_1_3_FEATURES = 53,
    CARD_VULKAN_TYPE_FEATURES_2 = 1000059000,
    CARD_VULKAN_TYPE_PROPERTIES_2 = 1000059001,
    CARD_VULKAN_TYPE_MEMORY_ALLOCATE_FLAGS_INFO = 1000060000,
    CARD_VULKAN_TYPE_ID_PROPERTIES = 1000071004,
    CARD_VULKAN_TYPE_BUFFER_DEVICE_ADDRESS_INFO = 1000244001,
    CARD_VULKAN_TYPE_MAINTENANCE_4_PROPERTIES = 1000413001,

    // A device that computes on the processor, and a family of queues that
    // takes programs.
    CARD_VULKAN_DEVICE_TYPE_CPU = 4,
    CARD_VULKAN_QUEUE_COMPUTE = 1u << 1,

    // Memory: on the card; where the processor reaches it; where the
    // processor reads it fast; kept from the processor's side altogether.
    CARD_VULKAN_MEMORY_DEVICE_LOCAL = 1u << 0,
    CARD_VULKAN_MEMORY_HOST_VISIBLE = 1u << 1,
    CARD_VULKAN_MEMORY_HOST_CACHED = 1u << 3,
    CARD_VULKAN_MEMORY_PROTECTED = 1u << 5,
    // Memory that a program is to reach by its address.
    CARD_VULKAN_ALLOCATE_DEVICE_ADDRESS = 1u << 1,

    // What a buffer is used for: copied from and to, and read and written
    // by programs at its address.
    CARD_VULKAN_USAGE_TRANSFER_SRC = 1u << 0,
    CARD_VULKAN_USAGE_TRANSFER_DST = 1u << 1,
    CARD_VULKAN_USAGE_STORAGE_BUFFER = 1u << 5,
    CARD_VULKAN_USAGE_SHADER_DEVICE_ADDRESS = 1u << 17,

    // Commands: each list of them is begun anew by itself, and is handed
    // to the queue once.
    CARD_VULKAN_POOL_RESET_COMMAND_BUFFER = 1u << 1,
    CARD_VULKAN_COMMANDS_ONE_TIME_SUBMIT = 1u << 0,

    // Programs: the stage that computes, as that of a module and as one
    // that commands wait for; the stage that copies; a pipeline whose
    // blocks are numbered from another number than zero; where a pipeline
    // that computes is bound.
    CARD_VULKAN_SHADER_STAGE_COMPUTE = 1u << 5,
    CARD_VULKAN_STAGE_COMPUTE_SHADER = 1u << 11,
    CARD_VULKAN_STAGE_TRANSFER = 1u << 12,
    CARD_VULKAN_PIPELINE_DISPATCH_BASE = 1u << 4,
    CARD_VULKAN_BIND_POINT_COMPUTE = 1,

    // What is done to memory: read and written by a program, and by a
    // copy.
    CARD_VULKAN_ACCESS_SHADER_READ = 1u << 5,
    CARD_VULKAN_ACCESS_SHADER_WRITE = 1u << 6,
    CARD_VULKAN_ACCESS_TRANSFER_READ = 1u << 11,
    CARD_VULKAN_ACCESS_TRANSFER_WRITE = 1u << 12,
};

enum : uint64_t {
    // All of a piece of mapped memory.
    CARD_VULKAN_WHOLE_SIZE = UINT64_MAX,
};

enum : uint32_t {
    // The blocks in a row of a run. A run has two dimensions of up to
    // 65535 blocks each on every card, and its blocks are numbered row by
    // row.
    CARD_VULKAN_ROW = 65535,
};

enum : size_t {
    // The fewest threads that a block has on any card of Vulkan 1.3.
    CARD_VULKAN_THREADS_LEAST = 128,
    // The bytes of the memory that copies pass through.
    CARD_STAGING = (size_t)1 << 24,
};

static struct card_vulkan card_vulkan;

// The most cards of a machine that are counted.
enum : size_t { CARD_DEVICES = 64 };

// A card of the machine: its kind, and what its driver knows it by. For
// one of the PTX kind that is a number, with the bytes by which Vulkan
// knows the same card; for one of the SPIR-V kind, a device and the family
// of its queues that takes the programs.
struct card_device {
    enum card_kind kind;
    int number;
    uint8_t id[CARD_ID_BYTES];
    void *physical;
    uint32_t family;
};

// The cards, those of the PTX kind first, each kind in the order in which
// its driver lists them. Written once, when the drivers are started, and
// only read after that.
static struct card_device card_devices[CARD_DEVICES];
static size_t card_devices_count;

// The kinds of card that are listed.
static atomic_uint card_kinds = CARD_PTX | CARD_SPIRV;

void card_limit(unsigned kinds)
{
    atomic_store_explicit(&card_kinds, kinds, memory_order_relaxed);
}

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
    return all[1];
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
static uint32_t card_code_at(struct card_code *code, enum card_type type, uint32_t address,
                             uint32_t index)
{
    const uint32_t memory = card_code_value(code, CARD_SPIRV_OP_CONVERT_U_TO_PTR,
                                            code->memory[type], CARD_CODE_LIST(address));

    return card_code_value(code, CARD_SPIRV_OP_ACCESS_CHAIN, code->number[type],
                           CARD_CODE_LIST(memory, card_code_number(code, CARD_WORD, 0), index));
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
// apart there is made when the memory is first taken. Where this file
// reaches no library no card builds an entry, and nothing keeps the
// callers of card_words() apart, of whom card.h allows one at a time.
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

static struct card_code *card_code_take(void)
{
#if defined(CARD_LIBRARIES)
    call_once(&card_code_lockable, card_code_lock);
    const int taken = mtx_lock(&card_code_taken);

    assert(taken == thrd_success);
#endif
    return &card_code_built;
}

static void card_code_give(void)
{
#if defined(CARD_LIBRARIES)
    const int given = mtx_unlock(&card_code_taken);

    assert(given == thrd_success);
#endif
}

// Builds an entry of a program for blocks of so many threads, in the
// memory that the caller has taken. Returns how many words it is.
static size_t card_code_build(struct card_code *code, const struct card_program *program,
                              const char *entry, size_t threads)
{
    assert(program->spirv != nullptr);
    card_code_begin(code, threads);
    program->spirv(code, entry, threads);
    return card_code_finish(code);
}

// Notes what a driver answered: anything but zero fails the card, and the
// first such answer is kept.
static bool card_check(struct card *card, int answer)
{
    if (answer != 0 && card->failure == 0) {
        card->failure = answer;
    }
    return answer == 0;
}

// The entry of a program that a card has ready for blocks of so many
// threads, or null.
static const struct card_entry *card_ready(const struct card *card,
                                           const struct card_program *program, const char *name,
                                           size_t threads)
{
    for (size_t i = 0; i < card->entries_count; i++) {
        const struct card_entry *const entry = &card->entries[i];

        if (entry->program == program && entry->threads == threads &&
            strcmp(entry->name, name) == 0) {
            return entry;
        }
    }
    return nullptr;
}

// The cards of the PTX kind.

static bool card_cuda_open(struct card *card, const struct card_device *device)
{
    void *context;
    void *current;

    if (card_cuda.device_name(card->name, (int)CARD_NAME_BYTES, device->number) != 0 ||
        card_cuda.device_bytes(&card->bytes, device->number) != 0 ||
        card_cuda.context_create(&context, 0, device->number) != 0) {
        return false;
    }
    // The driver has made the new context the one that the calls of this
    // thread are for. Each function below does that for the time of its
    // own calls and no longer, so the next of them may come from another
    // thread, and a thread is left as it was found.
    if (card_cuda.context_pop(&current) != 0) {
        card_cuda.context_destroy(context);
        return false;
    }
    card->kind = CARD_PTX;
    card->maker = CARD_NVIDIA;
    card->threads = CARD_THREADS;
    card->context = context;
    return true;
}

// Before the calls of a function to the driver, and after them. A card
// that has failed is not entered.
static bool card_cuda_enter(struct card *card)
{
    return card->failure == 0 && card_check(card, card_cuda.context_push(card->context));
}

static bool card_cuda_leave(struct card *card)
{
    void *context;

    card_check(card, card_cuda.context_pop(&context));
    return card->failure == 0;
}

static bool card_cuda_allocate(struct card *card, struct card_memory *memory, size_t bytes)
{
    uint64_t address;

    if (!card_cuda_enter(card)) {
        return false;
    }
    const int answer = card_cuda.allocate(&address, bytes);

    if (answer != CARD_CUDA_NO_MEMORY) {
        card_check(card, answer);
    }
    if (!card_cuda_leave(card) || answer != 0) {
        return false;
    }
    *memory = (struct card_memory){address, bytes};
    return true;
}

static void card_cuda_free(struct card *card, struct card_memory memory)
{
    if (card_cuda_enter(card)) {
        card_check(card, card_cuda.free(memory.address));
        card_cuda_leave(card);
    }
}

static bool card_cuda_write(struct card *card, struct card_memory to, const void *from,
                            size_t bytes)
{
    if (!card_cuda_enter(card)) {
        return false;
    }
    card_check(card, card_cuda.write(to.address, from, bytes));
    return card_cuda_leave(card);
}

static bool card_cuda_read(struct card *card, void *to, struct card_memory from, size_t bytes)
{
    if (!card_cuda_enter(card)) {
        return false;
    }
    card_check(card, card_cuda.read(to, from.address, bytes));
    return card_cuda_leave(card);
}

// Makes an entry of a program ready: the driver translates the program
// unless the card has an entry of it already. Null if the card fails over
// it.
static void *card_cuda_prepare(struct card *card, const struct card_program *program,
                               const char *name, size_t threads, size_t parameters)
{
    void *module = nullptr;
    void *function;
    size_t count;

    assert(program->ptx != nullptr);
    for (size_t i = 0; i < card->entries_count; i++) {
        if (card->entries[i].program == program) {
            module = card->entries[i].module;
        }
    }
    if (module == nullptr &&
        !card_check(card, card_cuda.module_load(&module, program->ptx, 0, nullptr, nullptr))) {
        return nullptr;
    }
    if (!card_check(card, card_cuda.module_function(&function, module, name)) ||
        !card_check(card, card_cuda.function_parameters(function, &count))) {
        return nullptr;
    }
    // The parameters go to the driver as an array of numbers of 64 bits,
    // of which it takes as many, and as wide ones, as the entry declares.
    assert(count == parameters);
    for (size_t i = 0; i < count; i++) {
        size_t offset;
        size_t bytes;

        if (!card_check(card, card_cuda.function_parameter(function, i, &offset, &bytes))) {
            return nullptr;
        }
        assert(bytes == sizeof(uint64_t));
    }
    card->entries[card->entries_count++] =
        (struct card_entry){program, name, threads, module, function};
    return function;
}

static bool card_cuda_run(struct card *card, const struct card_entry *ready,
                          const struct card_program *program, const char *entry, size_t blocks,
                          size_t threads, const uint64_t *parameters, size_t count)
{
    uint64_t values[CARD_PARAMETERS];
    void *pointers[CARD_PARAMETERS];

    if (!card_cuda_enter(card)) {
        return false;
    }
    void *const function = ready != nullptr
                               ? ready->function
                               : card_cuda_prepare(card, program, entry, threads, count);

    if (function != nullptr) {
        // The driver takes a pointer to each parameter, and not one to a
        // constant.
        for (size_t i = 0; i < count; i++) {
            values[i] = parameters[i];
            pointers[i] = &values[i];
        }
        card_check(card, card_cuda.launch(function, (unsigned)blocks, 1, 1, (unsigned)threads, 1,
                                          1, 0, nullptr, pointers, nullptr));
    }
    return card_cuda_leave(card);
}

static bool card_cuda_wait(struct card *card)
{
    if (!card_cuda_enter(card)) {
        return false;
    }
    card_check(card, card_cuda.context_wait());
    return card_cuda_leave(card);
}

// The cards of the SPIR-V kind.
//
// A card that is open is a device of Vulkan with one queue, which runs
// what it is handed in the order in which it was handed it. What it is
// handed are lists of commands. A list is open from its first command
// until the queue gets it, which is when a program has been added to it or
// when the card is waited for; the copies to the card before that are
// commands of the same list, so they cost no handing over of their own.
// The card has CARD_RUNS lists, which it uses in turn: a list that the
// queue has not finished cannot be written anew, so when all are used the
// queue is waited for.
//
// A piece of memory is a buffer of the device with memory of its own, at
// an address that the device gives it. The programs know a piece by that
// address alone. The driver copies between buffers, so the card keeps for
// each piece which buffer it is, and has one buffer where the processor
// reaches it: bytes go there first and are copied on, or come from there
// last. Bytes on their way to the card stay there until their copy has
// been carried out, each behind the ones before, and the buffer is free
// again when the queue has been waited for.

// One member of what a device says of itself.
static uint32_t card_vulkan_property(const struct card_vulkan_properties *properties, size_t at)
{
    uint32_t value;

    memcpy(&value, properties->bytes + at, sizeof value);
    return value;
}

// The first kind of memory among the allowed ones that is all of `wanted`
// and not kept from the processor's side of the driver. Returns the number
// of kinds if there is none.
static uint32_t card_vulkan_kind(const struct card_vulkan_memory *memory, uint32_t allowed,
                                 uint32_t wanted)
{
    for (uint32_t i = 0; i < memory->types_count; i++) {
        if ((allowed >> i & 1) != 0 &&
            (memory->types[i].flags & (wanted | CARD_VULKAN_MEMORY_PROTECTED)) == wanted) {
            return i;
        }
    }
    return memory->types_count;
}

// A buffer of so many bytes with memory of its own, of a kind that is all
// of `wanted` or, where there is none, all of `otherwise`. Returns what
// the driver answered, which is that there is no memory where the device
// has no such kind or not so much of it. Then nothing is left of the
// buffer.
static int card_vulkan_buffer(struct card *card, void **buffer, void **memory, uint64_t bytes,
                              uint32_t usage, uint32_t wanted, uint32_t otherwise)
{
    const struct card_vulkan_buffer_info info = {
        .type = CARD_VULKAN_TYPE_BUFFER_CREATE_INFO,
        .bytes = bytes,
        .usage = usage,
    };
    const struct card_vulkan_allocate_flags flags = {
        .type = CARD_VULKAN_TYPE_MEMORY_ALLOCATE_FLAGS_INFO,
        .flags = (usage & CARD_VULKAN_USAGE_SHADER_DEVICE_ADDRESS) != 0
                     ? CARD_VULKAN_ALLOCATE_DEVICE_ADDRESS
                     : 0,
    };
    struct card_vulkan_requirements requirements;
    struct card_vulkan_memory kinds;
    int answer = card_vulkan.buffer_create(card->device, &info, nullptr, buffer);

    // What a call was to make is anything at all when the call fails.
    if (answer != 0) {
        *buffer = nullptr;
        *memory = nullptr;
        return answer;
    }
    card_vulkan.buffer_requirements(card->device, *buffer, &requirements);
    card_vulkan.device_memory(card->physical, &kinds);
    uint32_t kind = card_vulkan_kind(&kinds, requirements.types, wanted);

    if (kind == kinds.types_count) {
        kind = card_vulkan_kind(&kinds, requirements.types, otherwise);
    }
    // The driver is not asked for more than all the memory of the kind:
    // that is for the caller to see to.
    if (kind == kinds.types_count ||
        requirements.bytes > kinds.heaps[kinds.types[kind].heap].bytes) {
        answer = CARD_VULKAN_ERROR_OUT_OF_DEVICE_MEMORY;
    } else {
        const struct card_vulkan_allocate_info allocation = {
            .type = CARD_VULKAN_TYPE_MEMORY_ALLOCATE_INFO,
            .next = &flags,
            .bytes = requirements.bytes,
            .memory_type = kind,
        };

        answer = card_vulkan.memory_allocate(card->device, &allocation, nullptr, memory);
        if (answer == 0) {
            answer = card_vulkan.buffer_bind(card->device, *buffer, *memory, 0);
            if (answer != 0) {
                card_vulkan.memory_free(card->device, *memory, nullptr);
            }
        }
    }
    if (answer != 0) {
        card_vulkan.buffer_destroy(card->device, *buffer, nullptr);
        *buffer = nullptr;
        *memory = nullptr;
    }
    return answer;
}

// Destroys all that a card has open, when the device has finished what it
// was handed. What the wait answers changes nothing here.
static void card_vulkan_shut(struct card *card)
{
    card_vulkan.device_wait(card->device);
    for (size_t i = 0; i < card->entries_count; i++) {
        card_vulkan.pipeline_destroy(card->device, card->entries[i].function, nullptr);
    }
    for (size_t i = 0; i < card->pieces_count; i++) {
        card_vulkan.buffer_destroy(card->device, card->pieces[i].buffer, nullptr);
        card_vulkan.memory_free(card->device, card->pieces[i].memory, nullptr);
    }
    // Memory that is freed is mapped no longer.
    card_vulkan.buffer_destroy(card->device, card->staging, nullptr);
    card_vulkan.memory_free(card->device, card->staging_memory, nullptr);
    card_vulkan.layout_destroy(card->device, card->layout, nullptr);
    card_vulkan.pool_destroy(card->device, card->pool, nullptr);
    card_vulkan.device_destroy(card->device, nullptr);
}

// Makes what a device that is open works with: its lists of commands, the
// layout of its pipelines, and the memory that the processor reaches. What
// a call was to make is anything at all when the call fails, so that is
// not kept.
static bool card_vulkan_equip(struct card *card, uint32_t family)
{
    const struct card_vulkan_pool_info pool = {
        .type = CARD_VULKAN_TYPE_COMMAND_POOL_CREATE_INFO,
        .flags = CARD_VULKAN_POOL_RESET_COMMAND_BUFFER,
        .family = family,
    };
    // The parameters of an entry are constants of its pipeline, and
    // nothing else belongs to the layout of one.
    static const struct card_vulkan_constants constants = {
        .stages = CARD_VULKAN_SHADER_STAGE_COMPUTE,
        .bytes = CARD_PARAMETERS * sizeof(uint64_t),
    };
    static const struct card_vulkan_layout_info layout = {
        .type = CARD_VULKAN_TYPE_PIPELINE_LAYOUT_CREATE_INFO,
        .constants_count = 1,
        .constants = &constants,
    };

    if (card_vulkan.pool_create(card->device, &pool, nullptr, &card->pool) != 0) {
        card->pool = nullptr;
        return false;
    }
    const struct card_vulkan_commands_info commands = {
        .type = CARD_VULKAN_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
        .pool = card->pool,
        .count = CARD_RUNS,
    };

    if (card_vulkan.commands_allocate(card->device, &commands, card->commands) != 0) {
        return false;
    }
    if (card_vulkan.layout_create(card->device, &layout, nullptr, &card->layout) != 0) {
        card->layout = nullptr;
        return false;
    }
    return card_vulkan_buffer(card, &card->staging, &card->staging_memory, CARD_STAGING,
                              CARD_VULKAN_USAGE_TRANSFER_SRC | CARD_VULKAN_USAGE_TRANSFER_DST,
                              CARD_VULKAN_MEMORY_HOST_VISIBLE | CARD_VULKAN_MEMORY_HOST_CACHED,
                              CARD_VULKAN_MEMORY_HOST_VISIBLE) == 0 &&
           card_vulkan.memory_map(card->device, card->staging_memory, 0, CARD_VULKAN_WHOLE_SIZE, 0,
                                  &card->staged) == 0;
}

static bool card_vulkan_open(struct card *card, const struct card_device *from)
{
    static const float priority = 1.0f;
    const struct card_vulkan_queue_info queue = {
        .type = CARD_VULKAN_TYPE_DEVICE_QUEUE_CREATE_INFO,
        .family = from->family,
        .count = 1,
        .priorities = &priority,
    };
    struct card_vulkan_features products = {
        .type = CARD_VULKAN_TYPE_VULKAN_1_3_FEATURES,
        .flags[CARD_VULKAN_SHADER_INTEGER_DOT_PRODUCT] = 1,
    };
    struct card_vulkan_features addresses = {
        .type = CARD_VULKAN_TYPE_VULKAN_1_2_FEATURES,
        .next = &products,
        .flags[CARD_VULKAN_BUFFER_DEVICE_ADDRESS] = 1,
    };
    struct card_vulkan_features features = {
        .type = CARD_VULKAN_TYPE_FEATURES_2,
        .next = &addresses,
        .flags[CARD_VULKAN_SHADER_INT64] = 1,
    };
    const struct card_vulkan_device_info info = {
        .type = CARD_VULKAN_TYPE_DEVICE_CREATE_INFO,
        .next = &features,
        .queues_count = 1,
        .queues = &queue,
    };
    struct card_vulkan_largest largest = {.type = CARD_VULKAN_TYPE_MAINTENANCE_4_PROPERTIES};
    struct card_vulkan_properties2 properties = {
        .type = CARD_VULKAN_TYPE_PROPERTIES_2,
        .next = &largest,
    };
    struct card_vulkan_memory kinds;

    card_vulkan.device_properties2(from->physical, &properties);
    card_vulkan.device_memory(from->physical, &kinds);
    for (size_t i = 0; i + 1 < CARD_NAME_BYTES; i++) {
        card->name[i] = (char)properties.properties.bytes[CARD_VULKAN_AT_DEVICE_NAME + i];
        if (card->name[i] == 0) {
            break;
        }
    }
    // The memory of the card is that of the kind that pieces are made of.
    uint32_t kind = card_vulkan_kind(&kinds, UINT32_MAX, CARD_VULKAN_MEMORY_DEVICE_LOCAL);

    if (kind == kinds.types_count) {
        kind = card_vulkan_kind(&kinds, UINT32_MAX, 0);
    }
    if (kind == kinds.types_count) {
        return false;
    }
    card->bytes = kinds.heaps[kinds.types[kind].heap].bytes;
    card->maker = card_vulkan_property(&properties.properties, CARD_VULKAN_AT_VENDOR_ID);
    const uint32_t most = card_vulkan_property(&properties.properties,
                                               CARD_VULKAN_AT_MAX_COMPUTE_WORK_GROUP_INVOCATIONS);
    const uint32_t along = card_vulkan_property(&properties.properties,
                                                CARD_VULKAN_AT_MAX_COMPUTE_WORK_GROUP_SIZE);

    card->threads = most < along ? most : along;
    if (card->threads > CARD_THREADS) {
        card->threads = CARD_THREADS;
    }
    memcpy(&card->staged_step, properties.properties.bytes + CARD_VULKAN_AT_NON_COHERENT_ATOM_SIZE,
           sizeof card->staged_step);
    card->piece_most = largest.bytes;
    card->physical = from->physical;
    if (card_vulkan.device_create(from->physical, &info, nullptr, &card->device) != 0) {
        return false;
    }
    card_vulkan.device_queue(card->device, from->family, 0, &card->queue);
    if (card_vulkan_equip(card, from->family)) {
        card->kind = CARD_SPIRV;
        return true;
    }
    card_vulkan_shut(card);
    return false;
}

// Hands the commands that the queue has not yet to it.
static bool card_vulkan_submit(struct card *card)
{
    if (card->failure != 0) {
        return false;
    }
    if (!card->commands_open) {
        return true;
    }
    void *commands = card->commands[card->commands_used - 1];
    const struct card_vulkan_submit submit = {
        .type = CARD_VULKAN_TYPE_SUBMIT_INFO,
        .commands_count = 1,
        .commands = &commands,
    };

    card->commands_open = false;
    return card_check(card, card_vulkan.commands_end(commands)) &&
           card_check(card, card_vulkan.queue_submit(card->queue, 1, &submit, nullptr));
}

// Waits until the card has done all that it was given. Every list of
// commands is free then, and so is the memory that bytes pass through.
static bool card_vulkan_wait(struct card *card)
{
    if (!card_vulkan_submit(card) || !card_check(card, card_vulkan.queue_wait(card->queue))) {
        return false;
    }
    card->commands_used = 0;
    card->staged_used = 0;
    return true;
}

// The list that the next command goes to, or null if the card fails over
// it: the one that is open, or a new one, for which the card is waited for
// when none is free. Whatever the command reads was written before it, by
// a program or by a copy: a command that says so goes first, which Vulkan
// requires where one piece of work reads what another wrote.
static void *card_vulkan_begin(struct card *card)
{
    static const struct card_vulkan_begin_info info = {
        .type = CARD_VULKAN_TYPE_COMMAND_BUFFER_BEGIN_INFO,
        .flags = CARD_VULKAN_COMMANDS_ONE_TIME_SUBMIT,
    };
    static const struct card_vulkan_barrier barrier = {
        .type = CARD_VULKAN_TYPE_MEMORY_BARRIER,
        .from = CARD_VULKAN_ACCESS_SHADER_WRITE | CARD_VULKAN_ACCESS_TRANSFER_WRITE,
        .to = CARD_VULKAN_ACCESS_SHADER_READ | CARD_VULKAN_ACCESS_SHADER_WRITE |
              CARD_VULKAN_ACCESS_TRANSFER_READ | CARD_VULKAN_ACCESS_TRANSFER_WRITE,
    };

    if (!card->commands_open) {
        if ((card->commands_used == CARD_RUNS && !card_vulkan_wait(card)) ||
            !card_check(card,
                        card_vulkan.commands_begin(card->commands[card->commands_used], &info))) {
            return nullptr;
        }
        card->commands_used++;
        card->commands_open = true;
    }
    void *const commands = card->commands[card->commands_used - 1];

    card_vulkan.barrier(commands, CARD_VULKAN_STAGE_COMPUTE_SHADER | CARD_VULKAN_STAGE_TRANSFER,
                        CARD_VULKAN_STAGE_COMPUTE_SHADER | CARD_VULKAN_STAGE_TRANSFER, 0, 1,
                        &barrier, 0, nullptr, 0, nullptr);
    return commands;
}

static bool card_vulkan_allocate(struct card *card, struct card_memory *memory, size_t bytes)
{
    struct card_piece piece = {.bytes = bytes};

    if (card->failure != 0 || card->pieces_count == CARD_PIECES || bytes > card->piece_most) {
        return false;
    }
    const int answer = card_vulkan_buffer(
        card, &piece.buffer, &piece.memory, bytes,
        CARD_VULKAN_USAGE_TRANSFER_SRC | CARD_VULKAN_USAGE_TRANSFER_DST |
            CARD_VULKAN_USAGE_STORAGE_BUFFER | CARD_VULKAN_USAGE_SHADER_DEVICE_ADDRESS,
        CARD_VULKAN_MEMORY_DEVICE_LOCAL, 0);

    if (answer == CARD_VULKAN_ERROR_OUT_OF_DEVICE_MEMORY ||
        answer == CARD_VULKAN_ERROR_OUT_OF_HOST_MEMORY || !card_check(card, answer)) {
        return false;
    }
    const struct card_vulkan_address_info info = {
        .type = CARD_VULKAN_TYPE_BUFFER_DEVICE_ADDRESS_INFO,
        .buffer = piece.buffer,
    };

    piece.address = card_vulkan.buffer_address(card->device, &info);
    card->pieces[card->pieces_count++] = piece;
    *memory = (struct card_memory){piece.address, bytes};
    return true;
}

static void card_vulkan_free(struct card *card, struct card_memory memory)
{
    size_t which = 0;

    // A program that was started may still be at work in the piece.
    if (!card_vulkan_wait(card)) {
        return;
    }
    while (which < card->pieces_count && card->pieces[which].address != memory.address) {
        which++;
    }
    assert(which < card->pieces_count && card->pieces[which].bytes == memory.bytes);
    card_vulkan.buffer_destroy(card->device, card->pieces[which].buffer, nullptr);
    card_vulkan.memory_free(card->device, card->pieces[which].memory, nullptr);
    card->pieces[which] = card->pieces[--card->pieces_count];
}

// The piece that a part of the memory of the card lies in.
static const struct card_piece *card_vulkan_piece(const struct card *card,
                                                  struct card_memory memory, size_t bytes)
{
    const struct card_piece *piece = nullptr;

    for (size_t i = 0; i < card->pieces_count && piece == nullptr; i++) {
        const struct card_piece *const one = &card->pieces[i];

        if (memory.address >= one->address && memory.address - one->address <= one->bytes &&
            bytes <= one->bytes - (memory.address - one->address)) {
            piece = one;
        }
    }
    assert(piece != nullptr);
    return piece;
}

// Where `bytes` bytes pass through the memory that the processor reaches:
// behind those of the copies that may be under way, in the whole steps in
// which the driver takes note of bytes there.
static struct card_vulkan_range card_vulkan_through(const struct card *card, size_t bytes)
{
    const uint64_t beyond = bytes % card->staged_step;

    return (struct card_vulkan_range){
        .type = CARD_VULKAN_TYPE_MAPPED_MEMORY_RANGE,
        .memory = card->staging_memory,
        .offset = card->staged_used,
        .bytes = beyond == 0 ? bytes : bytes + (card->staged_step - beyond),
    };
}

// Copies bytes to a part of a piece. They are taken at once, and copied
// when the commands go to the queue: with the next program, or when the
// card is waited for, or when the memory that they pass through is full.
static bool card_vulkan_write(struct card *card, struct card_memory to, const void *from,
                              size_t bytes)
{
    if (card->failure != 0) {
        return false;
    }
    const struct card_piece *const piece = card_vulkan_piece(card, to, bytes);

    for (size_t done = 0; done < bytes;) {
        if (card->staged_used == CARD_STAGING && !card_vulkan_wait(card)) {
            return false;
        }
        // The list comes before the place: the card may be waited for
        // over it, which frees the places.
        void *const commands = card_vulkan_begin(card);

        if (commands == nullptr) {
            return false;
        }
        const size_t room = (size_t)(CARD_STAGING - card->staged_used);
        const size_t some = bytes - done < room ? bytes - done : room;
        const struct card_vulkan_range range = card_vulkan_through(card, some);
        const struct card_vulkan_copy region = {
            .from = range.offset,
            .to = to.address - piece->address + done,
            .bytes = some,
        };

        memcpy((uint8_t *)card->staged + range.offset, (const uint8_t *)from + done, some);
        if (!card_check(card, card_vulkan.memory_flush(card->device, 1, &range))) {
            return false;
        }
        card_vulkan.copy(commands, card->staging, piece->buffer, 1, &region);
        card->staged_used += range.bytes;
        done += some;
    }
    return true;
}

// Copies bytes from a part of a piece, and waits for them.
static bool card_vulkan_read(struct card *card, void *to, struct card_memory from, size_t bytes)
{
    if (card->failure != 0) {
        return false;
    }
    const struct card_piece *const piece = card_vulkan_piece(card, from, bytes);

    for (size_t done = 0; done < bytes;) {
        if (card->staged_used == CARD_STAGING && !card_vulkan_wait(card)) {
            return false;
        }
        void *const commands = card_vulkan_begin(card);

        if (commands == nullptr) {
            return false;
        }
        const size_t room = (size_t)(CARD_STAGING - card->staged_used);
        const size_t some = bytes - done < room ? bytes - done : room;
        const struct card_vulkan_range range = card_vulkan_through(card, some);
        const struct card_vulkan_copy region = {
            .from = from.address - piece->address + done,
            .to = range.offset,
            .bytes = some,
        };

        card_vulkan.copy(commands, piece->buffer, card->staging, 1, &region);
        // The bytes are there when the copy has ended, and the processor
        // sees them when the driver has been asked for them.
        if (!card_vulkan_wait(card) ||
            !card_check(card, card_vulkan.memory_invalidate(card->device, 1, &range))) {
            return false;
        }
        memcpy((uint8_t *)to + done, (const uint8_t *)card->staged + range.offset, some);
        done += some;
    }
    return true;
}

// Makes an entry of a program ready: the entry is built, and the driver
// translates it into a pipeline for blocks of so many threads. Null if the
// card fails over it.
static void *card_vulkan_prepare(struct card *card, const struct card_program *program,
                                 const char *name, size_t threads, size_t parameters)
{
    struct card_vulkan_module_info info = {.type = CARD_VULKAN_TYPE_SHADER_MODULE_CREATE_INFO};
    struct card_vulkan_pipeline_info pipeline = {
        .type = CARD_VULKAN_TYPE_COMPUTE_PIPELINE_CREATE_INFO,
        .flags = CARD_VULKAN_PIPELINE_DISPATCH_BASE,
        .stage = {
            .type = CARD_VULKAN_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO,
            .stage = CARD_VULKAN_SHADER_STAGE_COMPUTE,
            .name = "main",
        },
        .layout = card->layout,
    };
    void *made = nullptr;
    struct card_code *const code = card_code_take();

    info.bytes = card_code_build(code, program, name, threads) * sizeof code->words[0];
    info.words = code->words;
    // The entry reads the parameters that it is given, up to the last.
    assert(code->parameters == parameters);
    const int answer = card_vulkan.module_create(card->device, &info, nullptr,
                                                 &pipeline.stage.module);

    card_code_give();
    if (!card_check(card, answer)) {
        return nullptr;
    }
    card_check(card,
               card_vulkan.pipeline_create(card->device, nullptr, 1, &pipeline, nullptr, &made));
    card_vulkan.module_destroy(card->device, pipeline.stage.module, nullptr);
    if (card->failure != 0) {
        return nullptr;
    }
    card->entries[card->entries_count++] =
        (struct card_entry){program, name, threads, nullptr, made};
    return made;
}

static bool card_vulkan_run(struct card *card, const struct card_entry *ready,
                            const struct card_program *program, const char *entry, size_t blocks,
                            size_t threads, const uint64_t *parameters, size_t count)
{
    uint64_t values[CARD_PARAMETERS] = {0};
    const uint32_t rows = (uint32_t)(blocks / CARD_VULKAN_ROW);
    const uint32_t beyond = (uint32_t)(blocks % CARD_VULKAN_ROW);

    if (card->failure != 0) {
        return false;
    }
    void *const pipeline = ready != nullptr
                               ? ready->function
                               : card_vulkan_prepare(card, program, entry, threads, count);

    if (pipeline == nullptr) {
        return false;
    }
    void *const commands = card_vulkan_begin(card);

    if (commands == nullptr) {
        return false;
    }
    for (size_t i = 0; i < count; i++) {
        values[i] = parameters[i];
    }
    card_vulkan.bind(commands, CARD_VULKAN_BIND_POINT_COMPUTE, pipeline);
    card_vulkan.push(commands, card->layout, CARD_VULKAN_SHADER_STAGE_COMPUTE, 0,
                     (uint32_t)sizeof values, values);
    // The whole rows of blocks, and then those of a last row that is not
    // whole.
    if (rows != 0) {
        card_vulkan.dispatch(commands, 0, 0, 0, CARD_VULKAN_ROW, rows, 1);
    }
    if (beyond != 0) {
        card_vulkan.dispatch(commands, 0, rows, 0, beyond, 1, 1);
    }
    return card_vulkan_submit(card);
}

#if defined(CARD_LIBRARIES)

struct card_name {
    const char *name;
    size_t at;
};

static const struct card_name card_cuda_names[] = {
    {"cuInit", offsetof(struct card_cuda, init)},
    {"cuDeviceGetCount", offsetof(struct card_cuda, device_count)},
    {"cuDeviceGet", offsetof(struct card_cuda, device)},
    {"cuDeviceGetName", offsetof(struct card_cuda, device_name)},
    {"cuDeviceTotalMem_v2", offsetof(struct card_cuda, device_bytes)},
    {"cuDeviceGetAttribute", offsetof(struct card_cuda, device_attribute)},
    {"cuDeviceGetUuid_v2", offsetof(struct card_cuda, device_id)},
    {"cuCtxCreate_v2", offsetof(struct card_cuda, context_create)},
    {"cuCtxDestroy_v2", offsetof(struct card_cuda, context_destroy)},
    {"cuCtxPushCurrent_v2", offsetof(struct card_cuda, context_push)},
    {"cuCtxPopCurrent_v2", offsetof(struct card_cuda, context_pop)},
    {"cuCtxSynchronize", offsetof(struct card_cuda, context_wait)},
    {"cuModuleLoadDataEx", offsetof(struct card_cuda, module_load)},
    {"cuModuleGetFunction", offsetof(struct card_cuda, module_function)},
    {"cuFuncGetParamCount", offsetof(struct card_cuda, function_parameters)},
    {"cuFuncGetParamInfo", offsetof(struct card_cuda, function_parameter)},
    {"cuMemAlloc_v2", offsetof(struct card_cuda, allocate)},
    {"cuMemFree_v2", offsetof(struct card_cuda, free)},
    {"cuMemcpyHtoD_v2", offsetof(struct card_cuda, write)},
    {"cuMemcpyDtoH_v2", offsetof(struct card_cuda, read)},
    {"cuLaunchKernel", offsetof(struct card_cuda, launch)},
};

static const struct card_name card_vulkan_names[] = {
    {"vkCreateInstance", offsetof(struct card_vulkan, instance_create)},
    {"vkEnumeratePhysicalDevices", offsetof(struct card_vulkan, devices)},
    {"vkGetPhysicalDeviceProperties", offsetof(struct card_vulkan, device_properties)},
    {"vkGetPhysicalDeviceProperties2", offsetof(struct card_vulkan, device_properties2)},
    {"vkGetPhysicalDeviceFeatures2", offsetof(struct card_vulkan, device_features)},
    {"vkGetPhysicalDeviceQueueFamilyProperties",
     offsetof(struct card_vulkan, device_families)},
    {"vkGetPhysicalDeviceMemoryProperties", offsetof(struct card_vulkan, device_memory)},
    {"vkCreateDevice", offsetof(struct card_vulkan, device_create)},
    {"vkDestroyDevice", offsetof(struct card_vulkan, device_destroy)},
    {"vkGetDeviceQueue", offsetof(struct card_vulkan, device_queue)},
    {"vkDeviceWaitIdle", offsetof(struct card_vulkan, device_wait)},
    {"vkQueueWaitIdle", offsetof(struct card_vulkan, queue_wait)},
    {"vkQueueSubmit", offsetof(struct card_vulkan, queue_submit)},
    {"vkCreateCommandPool", offsetof(struct card_vulkan, pool_create)},
    {"vkDestroyCommandPool", offsetof(struct card_vulkan, pool_destroy)},
    {"vkAllocateCommandBuffers", offsetof(struct card_vulkan, commands_allocate)},
    {"vkBeginCommandBuffer", offsetof(struct card_vulkan, commands_begin)},
    {"vkEndCommandBuffer", offsetof(struct card_vulkan, commands_end)},
    {"vkCreateBuffer", offsetof(struct card_vulkan, buffer_create)},
    {"vkDestroyBuffer", offsetof(struct card_vulkan, buffer_destroy)},
    {"vkGetBufferMemoryRequirements", offsetof(struct card_vulkan, buffer_requirements)},
    {"vkAllocateMemory", offsetof(struct card_vulkan, memory_allocate)},
    {"vkFreeMemory", offsetof(struct card_vulkan, memory_free)},
    {"vkBindBufferMemory", offsetof(struct card_vulkan, buffer_bind)},
    {"vkGetBufferDeviceAddress", offsetof(struct card_vulkan, buffer_address)},
    {"vkMapMemory", offsetof(struct card_vulkan, memory_map)},
    {"vkFlushMappedMemoryRanges", offsetof(struct card_vulkan, memory_flush)},
    {"vkInvalidateMappedMemoryRanges", offsetof(struct card_vulkan, memory_invalidate)},
    {"vkCreateShaderModule", offsetof(struct card_vulkan, module_create)},
    {"vkDestroyShaderModule", offsetof(struct card_vulkan, module_destroy)},
    {"vkCreatePipelineLayout", offsetof(struct card_vulkan, layout_create)},
    {"vkDestroyPipelineLayout", offsetof(struct card_vulkan, layout_destroy)},
    {"vkCreateComputePipelines", offsetof(struct card_vulkan, pipeline_create)},
    {"vkDestroyPipeline", offsetof(struct card_vulkan, pipeline_destroy)},
    {"vkCmdBindPipeline", offsetof(struct card_vulkan, bind)},
    {"vkCmdPushConstants", offsetof(struct card_vulkan, push)},
    {"vkCmdDispatchBase", offsetof(struct card_vulkan, dispatch)},
    {"vkCmdCopyBuffer", offsetof(struct card_vulkan, copy)},
    {"vkCmdPipelineBarrier", offsetof(struct card_vulkan, barrier)},
};

// The system hands out the address of a function as it does that of an
// object, and C has no conversion from the one to the other: the bytes of
// the address are copied to where the pointer to the function lies.
static_assert(sizeof(void *) == sizeof(int (*)(void)));
static_assert(sizeof(struct card_cuda) ==
              sizeof card_cuda_names / sizeof card_cuda_names[0] * sizeof(void *));
static_assert(sizeof(struct card_vulkan) ==
              sizeof card_vulkan_names / sizeof card_vulkan_names[0] * sizeof(void *));

static once_flag card_started = ONCE_FLAG_INIT;

// Finds the functions of a driver in its library. False if it lacks one of
// them: such a library drives no card here.
static bool card_bind(void *library, const struct card_name *names, size_t count,
                      void *functions)
{
    for (size_t i = 0; i < count; i++) {
        void *const address = dlsym(library, names[i].name);

        if (address == nullptr) {
            return false;
        }
        memcpy((unsigned char *)functions + names[i].at, &address, sizeof address);
    }
    return true;
}

// Starts CUDA and lists its cards.
static void card_cuda_list(void)
{
    int devices;

    if (card_cuda.init(0) != 0 || card_cuda.device_count(&devices) != 0) {
        return;
    }
    for (int ordinal = 0; ordinal < devices && card_devices_count < CARD_DEVICES; ordinal++) {
        struct card_device device = {.kind = CARD_PTX};
        int generation;
        int revision;

        // The programs are written for one generation of cards, and the
        // driver runs them on no other.
        if (card_cuda.device(&device.number, ordinal) == 0 &&
            card_cuda.device_attribute(&generation, CARD_CUDA_GENERATION, device.number) == 0 &&
            card_cuda.device_attribute(&revision, CARD_CUDA_REVISION, device.number) == 0 &&
            generation == CARD_GENERATION && revision == CARD_REVISION &&
            card_cuda.device_id(device.id, device.number) == 0) {
            card_devices[card_devices_count++] = device;
        }
    }
}

// Whether a device of Vulkan is a card: one of version 1.3 with what that
// version promises of threads, with the three features, with a queue for
// programs, and not one of the cards that are listed already. What
// computes on the processor is one only if `software` says so. Fills in
// what the card is known by.
static bool card_vulkan_listed(struct card_device *device, bool software)
{
    struct card_vulkan_properties properties;
    struct card_vulkan_features products = {.type = CARD_VULKAN_TYPE_VULKAN_1_3_FEATURES};
    struct card_vulkan_features addresses = {
        .type = CARD_VULKAN_TYPE_VULKAN_1_2_FEATURES,
        .next = &products,
    };
    struct card_vulkan_features features = {
        .type = CARD_VULKAN_TYPE_FEATURES_2,
        .next = &addresses,
    };
    struct card_vulkan_id id = {.type = CARD_VULKAN_TYPE_ID_PROPERTIES};
    struct card_vulkan_properties2 more = {.type = CARD_VULKAN_TYPE_PROPERTIES_2, .next = &id};
    struct card_vulkan_family families[CARD_VULKAN_FAMILIES];
    uint32_t count = CARD_VULKAN_FAMILIES;
    uint64_t step;

    // What the first version of Vulkan has is asked first: of a device
    // that is not of version 1.3 nothing more may be asked.
    card_vulkan.device_properties(device->physical, &properties);
    const uint32_t version = card_vulkan_property(&properties, CARD_VULKAN_AT_API_VERSION);
    const uint32_t kind = card_vulkan_property(&properties, CARD_VULKAN_AT_DEVICE_TYPE);
    const uint32_t most = card_vulkan_property(&properties,
                                               CARD_VULKAN_AT_MAX_COMPUTE_WORK_GROUP_INVOCATIONS);
    const uint32_t along = card_vulkan_property(&properties,
                                                CARD_VULKAN_AT_MAX_COMPUTE_WORK_GROUP_SIZE);

    memcpy(&step, properties.bytes + CARD_VULKAN_AT_NON_COHERENT_ATOM_SIZE, sizeof step);
    if (version >> CARD_VULKAN_VERSION_VARIANT != 0 || version < CARD_VULKAN_VERSION_1_3 ||
        (kind == CARD_VULKAN_DEVICE_TYPE_CPU && !software) ||
        most < CARD_VULKAN_THREADS_LEAST || along < CARD_VULKAN_THREADS_LEAST || step == 0 ||
        CARD_STAGING % step != 0) {
        return false;
    }
    card_vulkan.device_features(device->physical, &features);
    if (features.flags[CARD_VULKAN_SHADER_INT64] == 0 ||
        addresses.flags[CARD_VULKAN_BUFFER_DEVICE_ADDRESS] == 0 ||
        products.flags[CARD_VULKAN_SHADER_INTEGER_DOT_PRODUCT] == 0) {
        return false;
    }
    card_vulkan.device_properties2(device->physical, &more);
    for (size_t i = 0; i < card_devices_count; i++) {
        if (card_devices[i].kind == CARD_PTX &&
            memcmp(card_devices[i].id, id.device, CARD_ID_BYTES) == 0) {
            return false;
        }
    }
    card_vulkan.device_families(device->physical, &count, families);
    for (uint32_t i = 0; i < count; i++) {
        if ((families[i].flags & CARD_VULKAN_QUEUE_COMPUTE) != 0 && families[i].count != 0) {
            device->family = i;
            return true;
        }
    }
    return false;
}

// Starts Vulkan and lists its cards.
static void card_vulkan_list(bool software)
{
    static const struct card_vulkan_application application = {
        .type = CARD_VULKAN_TYPE_APPLICATION_INFO,
        .api = CARD_VULKAN_VERSION_1_3,
    };
    static const struct card_vulkan_instance_info info = {
        .type = CARD_VULKAN_TYPE_INSTANCE_CREATE_INFO,
        .application = &application,
    };
    void *instance;
    void *devices[CARD_DEVICES];
    uint32_t count = CARD_DEVICES;

    if (card_vulkan.instance_create(&info, nullptr, &instance) != 0) {
        return;
    }
    const int answer = card_vulkan.devices(instance, &count, devices);

    if (answer != 0 && answer != CARD_VULKAN_INCOMPLETE) {
        return;
    }
    for (uint32_t i = 0; i < count && card_devices_count < CARD_DEVICES; i++) {
        struct card_device device = {.kind = CARD_SPIRV, .physical = devices[i]};

        if (card_vulkan_listed(&device, software)) {
            card_devices[card_devices_count++] = device;
        }
    }
}

// Opens the libraries, which stay open: neither has a way back from having
// started.
static void card_start(void)
{
    const unsigned kinds = atomic_load_explicit(&card_kinds, memory_order_relaxed);

    if ((kinds & CARD_PTX) != 0) {
        void *const library = dlopen(CARD_CUDA, RTLD_NOW | RTLD_LOCAL);

        if (library != nullptr &&
            card_bind(library, card_cuda_names, sizeof card_cuda_names / sizeof card_cuda_names[0],
                      &card_cuda)) {
            card_cuda_list();
        }
    }
    if ((kinds & CARD_SPIRV) != 0) {
        void *const library = dlopen(CARD_VULKAN, RTLD_NOW | RTLD_LOCAL);

        if (library != nullptr &&
            card_bind(library, card_vulkan_names,
                      sizeof card_vulkan_names / sizeof card_vulkan_names[0], &card_vulkan)) {
            card_vulkan_list((kinds & CARD_SOFTWARE) != 0);
        }
    }
}

#endif

size_t card_count(void)
{
#if defined(CARD_LIBRARIES)
    call_once(&card_started, card_start);
#endif
    return card_devices_count;
}

bool card_open(struct card *card, size_t index)
{
    assert(index < card_count());
    const struct card_device *const device = &card_devices[index];

    *card = (struct card){0};
    if (!(device->kind == CARD_SPIRV ? card_vulkan_open(card, device)
                                     : card_cuda_open(card, device))) {
        *card = (struct card){0};
        return false;
    }
    return true;
}

void card_close(struct card *card)
{
    if (card->kind == CARD_SPIRV) {
        card_vulkan_shut(card);
    } else if (card->context != nullptr) {
        card_cuda.context_destroy(card->context);
    }
    *card = (struct card){0};
}

bool card_allocate(struct card *card, struct card_memory *memory, size_t bytes)
{
    *memory = (struct card_memory){0};
    // No driver allocates a piece without bytes.
    if (bytes == 0) {
        return card->failure == 0;
    }
    return card->kind == CARD_SPIRV ? card_vulkan_allocate(card, memory, bytes)
                                    : card_cuda_allocate(card, memory, bytes);
}

void card_free(struct card *card, struct card_memory memory)
{
    if (memory.bytes == 0) {
        return;
    }
    if (card->kind == CARD_SPIRV) {
        card_vulkan_free(card, memory);
    } else {
        card_cuda_free(card, memory);
    }
}

struct card_memory card_part(struct card_memory memory, size_t at, size_t bytes)
{
    assert(at <= memory.bytes && bytes <= memory.bytes - at);
    return (struct card_memory){memory.address + at, bytes};
}

bool card_write(struct card *card, struct card_memory to, const void *from, size_t bytes)
{
    assert(bytes <= to.bytes);
    if (bytes == 0) {
        return card->failure == 0;
    }
    return card->kind == CARD_SPIRV ? card_vulkan_write(card, to, from, bytes)
                                    : card_cuda_write(card, to, from, bytes);
}

bool card_read(struct card *card, void *to, struct card_memory from, size_t bytes)
{
    assert(bytes <= from.bytes);
    if (bytes == 0) {
        return card->failure == 0;
    }
    return card->kind == CARD_SPIRV ? card_vulkan_read(card, to, from, bytes)
                                    : card_cuda_read(card, to, from, bytes);
}

bool card_run(struct card *card, const struct card_program *program, const char *entry,
              size_t blocks, size_t threads, const uint64_t *parameters, size_t count)
{
    const struct card_entry *const ready = card_ready(card, program, entry, threads);

    assert(blocks >= 1 && blocks <= CARD_BLOCKS && threads >= 1 && threads <= card->threads);
    assert(count <= CARD_PARAMETERS);
    assert(ready != nullptr || card->entries_count < CARD_ENTRIES);
    return card->kind == CARD_SPIRV
               ? card_vulkan_run(card, ready, program, entry, blocks, threads, parameters, count)
               : card_cuda_run(card, ready, program, entry, blocks, threads, parameters, count);
}

bool card_wait(struct card *card)
{
    return card->kind == CARD_SPIRV ? card_vulkan_wait(card) : card_cuda_wait(card);
}

size_t card_words(const struct card_program *program, const char *entry, size_t threads,
                  uint32_t *words)
{
    assert(threads >= 1 && threads <= CARD_THREADS);
    struct card_code *const code = card_code_take();
    const size_t count = card_code_build(code, program, entry, threads);

    memcpy(words, code->words, count * sizeof code->words[0]);
    card_code_give();
    return count;
}
