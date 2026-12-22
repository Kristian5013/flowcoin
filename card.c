// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "card.h"

#include <assert.h>
#include <stdbit.h>
#include <string.h>

// The cards are reached through CUDA, the library of NVIDIA's driver, by
// its interface for C. The library is not linked: it is opened while the
// program runs, and its functions are found by their names. They are
// declared here, so no header of NVIDIA's is needed.
//
// That takes an operating system whose way of opening a library is
// written here, which is Linux. And it takes a processor that orders the
// bytes of a number as the card does, the lowest first, because numbers go
// to the card and come from it as the bytes that they are.
#if defined(__linux__) && __STDC_ENDIAN_NATIVE__ == __STDC_ENDIAN_LITTLE__
#define CARD_DRIVER "libcuda.so.1"
#include <dlfcn.h>
#include <threads.h>
#endif

// The functions of the driver. What they return is zero, or the number of
// an error. A device, a context, a module and a function are known by
// what the driver gives out for them.
struct card_driver {
    int (*init)(unsigned flags);
    int (*device_count)(int *count);
    int (*device)(int *device, int ordinal);
    int (*device_name)(char *name, int bytes, int device);
    int (*device_bytes)(size_t *bytes, int device);
    int (*device_attribute)(int *value, int attribute, int device);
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
    CARD_DRIVER_NO_MEMORY = 2,
    // The attributes of a device that say which generation it is of, and
    // what they are for the RTX 50 series.
    CARD_DRIVER_GENERATION = 75,
    CARD_DRIVER_REVISION = 76,
    CARD_GENERATION = 12,
    CARD_REVISION = 0,
};

static struct card_driver card_driver;

// The most cards of a machine that are counted.
enum : size_t { CARD_DEVICES = 64 };

// What the driver knows the cards by, in the order in which it lists them.
// Written once, when the driver is started, and only read after that.
static int card_devices[CARD_DEVICES];
static size_t card_devices_count;

#if defined(CARD_DRIVER)

static const struct {
    const char *name;
    size_t at;
} card_driver_names[] = {
    {"cuInit", offsetof(struct card_driver, init)},
    {"cuDeviceGetCount", offsetof(struct card_driver, device_count)},
    {"cuDeviceGet", offsetof(struct card_driver, device)},
    {"cuDeviceGetName", offsetof(struct card_driver, device_name)},
    {"cuDeviceTotalMem_v2", offsetof(struct card_driver, device_bytes)},
    {"cuDeviceGetAttribute", offsetof(struct card_driver, device_attribute)},
    {"cuCtxCreate_v2", offsetof(struct card_driver, context_create)},
    {"cuCtxDestroy_v2", offsetof(struct card_driver, context_destroy)},
    {"cuCtxPushCurrent_v2", offsetof(struct card_driver, context_push)},
    {"cuCtxPopCurrent_v2", offsetof(struct card_driver, context_pop)},
    {"cuCtxSynchronize", offsetof(struct card_driver, context_wait)},
    {"cuModuleLoadDataEx", offsetof(struct card_driver, module_load)},
    {"cuModuleGetFunction", offsetof(struct card_driver, module_function)},
    {"cuFuncGetParamCount", offsetof(struct card_driver, function_parameters)},
    {"cuFuncGetParamInfo", offsetof(struct card_driver, function_parameter)},
    {"cuMemAlloc_v2", offsetof(struct card_driver, allocate)},
    {"cuMemFree_v2", offsetof(struct card_driver, free)},
    {"cuMemcpyHtoD_v2", offsetof(struct card_driver, write)},
    {"cuMemcpyDtoH_v2", offsetof(struct card_driver, read)},
    {"cuLaunchKernel", offsetof(struct card_driver, launch)},
};

// The system hands out the address of a function as it does that of an
// object, and C has no conversion from the one to the other: the bytes of
// the address are copied to where the pointer to the function lies.
static_assert(sizeof(void *) == sizeof(int (*)(void)));
static_assert(sizeof(struct card_driver) ==
              sizeof card_driver_names / sizeof card_driver_names[0] * sizeof(void *));

static once_flag card_driver_once = ONCE_FLAG_INIT;

// Starts the driver and lists the cards.
static void card_driver_list(void)
{
    int devices;

    if (card_driver.init(0) != 0 || card_driver.device_count(&devices) != 0) {
        return;
    }
    for (int ordinal = 0; ordinal < devices && card_devices_count < CARD_DEVICES; ordinal++) {
        int device;
        int generation;
        int revision;

        // The programs are written for one generation of cards, and the
        // driver runs them on no other.
        if (card_driver.device(&device, ordinal) == 0 &&
            card_driver.device_attribute(&generation, CARD_DRIVER_GENERATION, device) == 0 &&
            card_driver.device_attribute(&revision, CARD_DRIVER_REVISION, device) == 0 &&
            generation == CARD_GENERATION && revision == CARD_REVISION) {
            card_devices[card_devices_count++] = device;
        }
    }
}

// Finds the functions of the driver in its library. False if it lacks one
// of them: such a library drives no card here.
static bool card_driver_bind(void *library)
{
    for (size_t i = 0; i < sizeof card_driver_names / sizeof card_driver_names[0]; i++) {
        void *const address = dlsym(library, card_driver_names[i].name);

        if (address == nullptr) {
            return false;
        }
        memcpy((unsigned char *)&card_driver + card_driver_names[i].at, &address,
               sizeof address);
    }
    return true;
}

// Opens the library, which stays open: it has no way back from having
// started.
static void card_driver_start(void)
{
    void *const library = dlopen(CARD_DRIVER, RTLD_NOW | RTLD_LOCAL);

    if (library != nullptr && card_driver_bind(library)) {
        card_driver_list();
    }
}

#endif

size_t card_count(void)
{
#if defined(CARD_DRIVER)
    call_once(&card_driver_once, card_driver_start);
#endif
    return card_devices_count;
}

bool card_open(struct card *card, size_t index)
{
    void *context;
    void *current;

    assert(index < card_count());
    *card = (struct card){0};
    if (card_driver.device_name(card->name, (int)CARD_NAME_BYTES, card_devices[index]) != 0 ||
        card_driver.device_bytes(&card->bytes, card_devices[index]) != 0 ||
        card_driver.context_create(&context, 0, card_devices[index]) != 0) {
        *card = (struct card){0};
        return false;
    }
    // The driver has made the new context the one that the calls of this
    // thread are for. Each function below does that for the time of its
    // own calls and no longer, so the next of them may come from another
    // thread, and a thread is left as it was found.
    if (card_driver.context_pop(&current) != 0) {
        card_driver.context_destroy(context);
        *card = (struct card){0};
        return false;
    }
    card->context = context;
    return true;
}

void card_close(struct card *card)
{
    if (card->context != nullptr) {
        card_driver.context_destroy(card->context);
    }
    *card = (struct card){0};
}

// Notes what the driver answered: anything but zero fails the card, and
// the first such answer is kept.
static bool card_check(struct card *card, int answer)
{
    if (answer != 0 && card->failure == 0) {
        card->failure = answer;
    }
    return answer == 0;
}

// Before the calls of a function to the driver, and after them. A card
// that has failed is not entered.
static bool card_enter(struct card *card)
{
    return card->failure == 0 && card_check(card, card_driver.context_push(card->context));
}

static bool card_leave(struct card *card)
{
    void *context;

    card_check(card, card_driver.context_pop(&context));
    return card->failure == 0;
}

bool card_allocate(struct card *card, struct card_memory *memory, size_t bytes)
{
    uint64_t address;

    *memory = (struct card_memory){0};
    // The driver allocates no piece without bytes.
    if (bytes == 0) {
        return card->failure == 0;
    }
    if (!card_enter(card)) {
        return false;
    }
    const int answer = card_driver.allocate(&address, bytes);

    if (answer != CARD_DRIVER_NO_MEMORY) {
        card_check(card, answer);
    }
    if (!card_leave(card) || answer != 0) {
        return false;
    }
    *memory = (struct card_memory){address, bytes};
    return true;
}

void card_free(struct card *card, struct card_memory memory)
{
    if (memory.bytes != 0 && card_enter(card)) {
        card_check(card, card_driver.free(memory.address));
        card_leave(card);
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
    if (!card_enter(card)) {
        return false;
    }
    card_check(card, card_driver.write(to.address, from, bytes));
    return card_leave(card);
}

bool card_read(struct card *card, void *to, struct card_memory from, size_t bytes)
{
    assert(bytes <= from.bytes);
    if (bytes == 0) {
        return card->failure == 0;
    }
    if (!card_enter(card)) {
        return false;
    }
    card_check(card, card_driver.read(to, from.address, bytes));
    return card_leave(card);
}

// The entry of a program that a card has ready, or null.
static const struct card_entry *card_ready(const struct card *card, const char *program,
                                           const char *name)
{
    for (size_t i = 0; i < card->entries_count; i++) {
        const struct card_entry *const entry = &card->entries[i];

        if (entry->program == program && strcmp(entry->name, name) == 0) {
            return entry;
        }
    }
    return nullptr;
}

// Makes an entry of a program ready: the driver translates the program
// unless the card has an entry of it already. Null if the card fails over
// it.
static void *card_prepare(struct card *card, const char *program, const char *name,
                          size_t parameters)
{
    void *module = nullptr;
    void *function;
    size_t count;

    for (size_t i = 0; i < card->entries_count; i++) {
        if (card->entries[i].program == program) {
            module = card->entries[i].module;
        }
    }
    if (module == nullptr &&
        !card_check(card, card_driver.module_load(&module, program, 0, nullptr, nullptr))) {
        return nullptr;
    }
    if (!card_check(card, card_driver.module_function(&function, module, name)) ||
        !card_check(card, card_driver.function_parameters(function, &count))) {
        return nullptr;
    }
    // The parameters go to the driver as an array of numbers of 64 bits,
    // of which it takes as many, and as wide ones, as the entry declares.
    assert(count == parameters);
    for (size_t i = 0; i < count; i++) {
        size_t offset;
        size_t bytes;

        if (!card_check(card, card_driver.function_parameter(function, i, &offset, &bytes))) {
            return nullptr;
        }
        assert(bytes == sizeof(uint64_t));
    }
    card->entries[card->entries_count++] = (struct card_entry){program, name, module, function};
    return function;
}

bool card_run(struct card *card, const char *program, const char *entry, size_t blocks,
              size_t threads, const uint64_t *parameters, size_t count)
{
    const struct card_entry *const ready = card_ready(card, program, entry);
    uint64_t values[CARD_PARAMETERS];
    void *pointers[CARD_PARAMETERS];

    assert(blocks >= 1 && blocks <= CARD_BLOCKS && threads >= 1 && threads <= CARD_THREADS);
    assert(count <= CARD_PARAMETERS);
    assert(ready != nullptr || card->entries_count < CARD_ENTRIES);
    if (!card_enter(card)) {
        return false;
    }
    void *const function = ready != nullptr ? ready->function
                                            : card_prepare(card, program, entry, count);

    if (function != nullptr) {
        // The driver takes a pointer to each parameter, and not one to a
        // constant.
        for (size_t i = 0; i < count; i++) {
            values[i] = parameters[i];
            pointers[i] = &values[i];
        }
        card_check(card, card_driver.launch(function, (unsigned)blocks, 1, 1, (unsigned)threads,
                                            1, 1, 0, nullptr, pointers, nullptr));
    }
    return card_leave(card);
}

bool card_wait(struct card *card)
{
    if (!card_enter(card)) {
        return false;
    }
    card_check(card, card_driver.context_wait());
    return card_leave(card);
}
