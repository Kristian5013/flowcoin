// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

// Tests of the parts of card.c. What it asks of a driver, in which order,
// and what it makes of each answer does not show on a card whose driver
// works: there every answer is a good one. So this file is card.c with
// tests after it, and the driver is one that the tests write themselves:
// it notes every call and answers as a test tells it to. No card is
// needed for that, and none is used.
//
// The functions that card.c offers are renamed here, to leave the names to
// the core that the other tests call.
#define card_count card_parts_count
#define card_open card_parts_open
#define card_close card_parts_close
#define card_allocate card_parts_allocate
#define card_free card_parts_free
#define card_part card_parts_part
#define card_write card_parts_write
#define card_read card_parts_read
#define card_run card_parts_run
#define card_wait card_parts_wait

#include "card.c"

#include "check.h"
#include "suites.h"

#include <stdio.h>
#include <stdlib.h>

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

enum : size_t {
    // The calls that the log has room for, and the most devices, contexts,
    // modules and functions that the driver of the tests gives out.
    LOG = 256,
    DEVICES = 70,
    CONTEXTS = 4,
    MODULES = 4,
    FUNCTIONS = 20,
};

// A call that answers with an error: the one of its letter that comes
// after `before` others of that letter.
struct failing {
    char letter;
    size_t before;
    int answer;
};

// The driver of the tests. A device is known by 100 and its place in the
// list, and a context, a module and a function by the address of a byte
// of the arrays below.
static struct {
    // A letter for every call, in the order of the calls:
    //
    //   i  starts the driver            n  the number of devices
    //   d  a device                     g  an attribute of a device
    //   s  the name of a device         b  the bytes of its memory
    //   c  makes a context              x  destroys one
    //   (  makes a context current      )  ends that
    //   w  waits                        m  loads a module
    //   f  a function of a module       p  the number of its parameters
    //   q  one parameter                l  launches a function
    //   a  allocates                    z  frees
    //   >  copies to the card           <  copies from it
    char log[LOG];
    size_t logged;
    struct failing failing[2];

    // What the driver has: devices with their two numbers, the parameters
    // of every function and their width, and the address of the memory
    // that it allocates next.
    int devices;
    int generations[DEVICES];
    int revisions[DEVICES];
    size_t parameters;
    size_t parameter_bytes;
    uint64_t address;

    // The context that is current, the one that the last call found
    // current which needs one, and whether any call came out of place:
    // one that needs a context without one, a context made current over
    // another, a parameter asked for out of turn.
    void *current;
    void *used;
    bool misplaced;

    // What the calls were given.
    unsigned started;
    int named;
    int name_bytes;
    int sized;
    unsigned made_flags;
    int made_device;
    size_t made;
    void *destroyed;
    const void *image;
    unsigned options;
    int *option_names;
    void **option_values;
    size_t loaded;
    void *function_module;
    char function_name[32];
    size_t found;
    void *counted;
    size_t asked;
    size_t allocated;
    uint64_t freed;
    uint64_t written_to;
    const void *written_from;
    size_t written;
    void *read_to;
    uint64_t read_from;
    size_t read;
    void *launched;
    unsigned grid[3];
    unsigned block[3];
    unsigned shared;
    void *stream;
    void **extra;
    uint64_t values[CARD_PARAMETERS];
} driver;

static char contexts[CONTEXTS];
static char modules[MODULES];
static char functions[FUNCTIONS];

// Notes a call and returns its answer.
static int note(char letter)
{
    assert(driver.logged + 1 < LOG);
    driver.log[driver.logged++] = letter;
    for (size_t i = 0; i < COUNT(driver.failing); i++) {
        struct failing *const failing = &driver.failing[i];

        if (failing->letter == letter) {
            if (failing->before == 0) {
                failing->letter = 0;
                return failing->answer;
            }
            failing->before--;
        }
    }
    return 0;
}

// The same for a call that needs a context.
static int note_within(char letter)
{
    driver.misplaced |= driver.current == nullptr;
    driver.used = driver.current;
    return note(letter);
}

static int fake_init(unsigned flags)
{
    driver.started = flags;
    return note('i');
}

static int fake_device_count(int *count)
{
    const int answer = note('n');

    if (answer == 0) {
        *count = driver.devices;
    }
    return answer;
}

static int fake_device(int *device, int ordinal)
{
    const int answer = note('d');

    if (answer == 0) {
        *device = 100 + ordinal;
    }
    return answer;
}

static int fake_device_attribute(int *value, int attribute, int device)
{
    const int answer = note('g');

    if (answer != 0) {
        return answer;
    }
    // The attributes that say which generation a device is of.
    if (attribute == 75) {
        *value = driver.generations[device - 100];
    } else if (attribute == 76) {
        *value = driver.revisions[device - 100];
    } else {
        return 1;
    }
    return 0;
}

static int fake_device_name(char *name, int bytes, int device)
{
    const int answer = note('s');

    if (answer == 0) {
        driver.named = device;
        driver.name_bytes = bytes;
        snprintf(name, (size_t)bytes, "a card of the tests");
    }
    return answer;
}

static int fake_device_bytes(size_t *bytes, int device)
{
    const int answer = note('b');

    if (answer == 0) {
        driver.sized = device;
        *bytes = 1000 * (size_t)device;
    }
    return answer;
}

static int fake_context_create(void **context, unsigned flags, int device)
{
    const int answer = note('c');

    if (answer == 0) {
        assert(driver.made < CONTEXTS);
        driver.misplaced |= driver.current != nullptr;
        driver.made_flags = flags;
        driver.made_device = device;
        // A context is current in the thread that made it.
        *context = &contexts[driver.made++];
        driver.current = *context;
    }
    return answer;
}

static int fake_context_destroy(void *context)
{
    const int answer = note('x');

    if (answer == 0) {
        driver.destroyed = context;
        if (driver.current == context) {
            driver.current = nullptr;
        }
    }
    return answer;
}

static int fake_context_push(void *context)
{
    const int answer = note('(');

    if (answer == 0) {
        driver.misplaced |= driver.current != nullptr;
        driver.current = context;
    }
    return answer;
}

static int fake_context_pop(void **context)
{
    const int answer = note(')');

    if (answer == 0) {
        driver.misplaced |= driver.current == nullptr;
        *context = driver.current;
        driver.current = nullptr;
    }
    return answer;
}

static int fake_context_wait(void)
{
    return note_within('w');
}

static int fake_module_load(void **module, const void *image, unsigned options, int *names,
                            void **values)
{
    const int answer = note_within('m');

    if (answer == 0) {
        assert(driver.loaded < MODULES);
        driver.image = image;
        driver.options = options;
        driver.option_names = names;
        driver.option_values = values;
        *module = &modules[driver.loaded++];
    }
    return answer;
}

static int fake_module_function(void **function, void *module, const char *name)
{
    const int answer = note_within('f');

    if (answer == 0) {
        assert(driver.found < FUNCTIONS && strlen(name) < sizeof driver.function_name);
        driver.function_module = module;
        strcpy(driver.function_name, name);
        *function = &functions[driver.found++];
        driver.asked = 0;
    }
    return answer;
}

static int fake_function_parameters(void *function, size_t *count)
{
    const int answer = note_within('p');

    if (answer == 0) {
        driver.counted = function;
        *count = driver.parameters;
    }
    return answer;
}

static int fake_function_parameter(void *function, size_t index, size_t *offset, size_t *bytes)
{
    const int answer = note_within('q');

    if (answer == 0) {
        driver.misplaced |= function != driver.counted || index != driver.asked;
        driver.asked++;
        *offset = index * driver.parameter_bytes;
        *bytes = driver.parameter_bytes;
    }
    return answer;
}

static int fake_allocate(uint64_t *address, size_t bytes)
{
    const int answer = note_within('a');

    if (answer == 0) {
        driver.allocated = bytes;
        *address = driver.address;
    }
    return answer;
}

static int fake_free(uint64_t address)
{
    const int answer = note_within('z');

    if (answer == 0) {
        driver.freed = address;
    }
    return answer;
}

static int fake_write(uint64_t to, const void *from, size_t bytes)
{
    const int answer = note_within('>');

    if (answer == 0) {
        driver.written_to = to;
        driver.written_from = from;
        driver.written = bytes;
    }
    return answer;
}

static int fake_read(void *to, uint64_t from, size_t bytes)
{
    const int answer = note_within('<');

    if (answer == 0) {
        driver.read_to = to;
        driver.read_from = from;
        driver.read = bytes;
        memset(to, 0x33, bytes);
    }
    return answer;
}

static int fake_launch(void *function, unsigned grid_x, unsigned grid_y, unsigned grid_z,
                       unsigned block_x, unsigned block_y, unsigned block_z,
                       unsigned shared_bytes, void *stream, void **parameters, void **extra)
{
    const int answer = note_within('l');

    if (answer == 0) {
        driver.launched = function;
        driver.grid[0] = grid_x;
        driver.grid[1] = grid_y;
        driver.grid[2] = grid_z;
        driver.block[0] = block_x;
        driver.block[1] = block_y;
        driver.block[2] = block_z;
        driver.shared = shared_bytes;
        driver.stream = stream;
        driver.extra = extra;
        // A driver reads as many parameters as the function has, each
        // through its pointer.
        for (size_t i = 0; i < driver.parameters; i++) {
            memcpy(&driver.values[i], parameters[i], sizeof driver.values[i]);
        }
    }
    return answer;
}

// A driver that has just been loaded, with two cards, in place of any
// other. What a test is to see as given is first set to what no call
// gives.
static void start(void)
{
    memset(&driver, 0, sizeof driver);
    driver.parameter_bytes = sizeof(uint64_t);
    driver.address = 0x7000;
    driver.started = 77;
    driver.made_flags = 77;
    driver.options = 77;
    driver.shared = 77;
    driver.stream = &driver;
    driver.extra = &driver.stream;
    card_driver = (struct card_driver){
        .init = fake_init,
        .device_count = fake_device_count,
        .device = fake_device,
        .device_name = fake_device_name,
        .device_bytes = fake_device_bytes,
        .device_attribute = fake_device_attribute,
        .context_create = fake_context_create,
        .context_destroy = fake_context_destroy,
        .context_push = fake_context_push,
        .context_pop = fake_context_pop,
        .context_wait = fake_context_wait,
        .module_load = fake_module_load,
        .module_function = fake_module_function,
        .function_parameters = fake_function_parameters,
        .function_parameter = fake_function_parameter,
        .allocate = fake_allocate,
        .free = fake_free,
        .write = fake_write,
        .read = fake_read,
        .launch = fake_launch,
    };
    card_devices[0] = 21;
    card_devices[1] = 22;
    card_devices_count = 2;
}

// Makes a call fail.
static void fail(char letter, size_t before, int answer)
{
    for (size_t i = 0; i < COUNT(driver.failing); i++) {
        if (driver.failing[i].letter == 0) {
            driver.failing[i] = (struct failing){letter, before, answer};
            return;
        }
    }
    assert(false);
}

// Whether the calls since the last look were these, each within the
// context that is expected where it needs one, and no context is left
// current.
static bool logged(const char *calls, const void *context)
{
    const bool same = strcmp(driver.log, calls) == 0 && driver.used == context &&
                      driver.current == nullptr && !driver.misplaced;

    memset(driver.log, 0, sizeof driver.log);
    driver.logged = 0;
    driver.used = nullptr;
    return same;
}

// After a call that the driver refused to end a context being current
// with: the context is current still, and these tests go on without it.
static void still_current(const void *context)
{
    CHECK(driver.current == context);
    driver.current = nullptr;
}

// A card of the driver, opened.
static void open_card(struct card *card, size_t index)
{
    CHECK(card_open(card, index));
    CHECK(logged("sbc)", nullptr));
}

#if defined(CARD_DRIVER)

static void no_start(void)
{
}

// A library without the functions of a driver is none, and this program
// is such a library. Nothing is taken from it.
static void test_bound(void)
{
    void *const self = dlopen(nullptr, RTLD_NOW);

    start();
    const struct card_driver before = card_driver;

    CHECK(self != nullptr && !card_driver_bind(self));
    CHECK(memcmp(&card_driver, &before, sizeof before) == 0);
}

// Lists the cards of a driver whose devices are of the given generations,
// and returns whether those of the given places were listed, with the
// given calls.
static bool lists(const char *calls, const size_t *places, size_t count)
{
    bool same = true;

    card_devices_count = 0;
    card_driver_list();
    same &= logged(calls, nullptr) && card_devices_count == count && card_count() == count;
    for (size_t i = 0; i < count && same; i++) {
        same &= card_devices[i] == 100 + (int)places[i];
    }
    return same;
}

// The cards are the devices of the generation that the programs are
// written for, in the order of the driver, and CARD_DEVICES of them at
// most. A device that the driver does not tell about is none, and a
// driver that does not start has none.
static void test_listed(void)
{
    static const int generations[] = {12, 12, 9, 13, 12, 11};
    static const int revisions[] = {0, 1, 0, 0, 0, 0};
    static const size_t both[] = {0, 4};
    static const size_t last[] = {4};
    static const struct {
        char letter;
        size_t before;
        const char *calls;
        size_t listed;
    } failures[] = {
        {'i', 0, "i", 0},
        {'n', 0, "in", 0},
        {'d', 0, "inddggdggdggdggdgg", 1},
        {'g', 0, "indgdggdggdggdggdgg", 1},
        {'g', 1, "indggdggdggdggdggdgg", 1},
    };

    static_assert(CARD_DEVICES == 64 && DEVICES > 64);
    start();
    driver.devices = COUNT(generations);
    memcpy(driver.generations, generations, sizeof generations);
    memcpy(driver.revisions, revisions, sizeof revisions);
    CHECK(lists("indggdggdggdggdggdgg", both, 2));
    CHECK(driver.started == 0);
    for (size_t c = 0; c < COUNT(failures); c++) {
        fail(failures[c].letter, failures[c].before, 5);
        CHECK(lists(failures[c].calls, last, failures[c].listed));
    }

    // More devices than are counted.
    char calls[LOG] = "in";
    size_t first[CARD_DEVICES];

    driver.devices = DEVICES;
    for (size_t i = 0; i < DEVICES; i++) {
        driver.generations[i] = 12;
        driver.revisions[i] = 0;
    }
    for (size_t i = 0; i < CARD_DEVICES; i++) {
        strcat(calls, "dgg");
        first[i] = i;
    }
    CHECK(lists(calls, first, CARD_DEVICES));
    driver.devices = CARD_DEVICES;
    CHECK(lists(calls, first, CARD_DEVICES));
}

#endif

// Opening a card: its name and its memory are asked for, and a context is
// made, which is not left current. If any of that fails nothing is open,
// and the object is zeros.
static void test_opened(void)
{
    static const char *const calls[] = {"s", "sb", "sbc", "sbc)x"};
    struct card card;

    start();
    memset(&card, 0xa5, sizeof card);
    CHECK(card_open(&card, 1));
    CHECK(logged("sbc)", nullptr));
    CHECK(strcmp(card.name, "a card of the tests") == 0 && card.bytes == 22000);
    CHECK(driver.named == 22 && driver.name_bytes == 64 && driver.sized == 22);
    CHECK(driver.made_flags == 0 && driver.made_device == 22);
    CHECK(card.context == &contexts[0] && card.failure == 0 && card.entries_count == 0);

    // Closing destroys the context, once.
    card_close(&card);
    CHECK(logged("x", nullptr) && driver.destroyed == &contexts[0]);
    CHECK(all_bytes((const uint8_t *)&card, sizeof card, 0));
    card_close(&card);
    CHECK(logged("", nullptr));

    for (size_t c = 0; c < COUNT(calls); c++) {
        start();
        memset(&card, 0xa5, sizeof card);
        fail("sbc)"[c], 0, 7);
        CHECK(!card_open(&card, 0));
        // A context that was made is destroyed.
        CHECK(driver.destroyed == (c == 3 ? &contexts[0] : nullptr));
        CHECK(logged(calls[c], nullptr));
        CHECK(all_bytes((const uint8_t *)&card, sizeof card, 0));
    }
}

static const char program[] = "a program";
// The same text at another address, and another text.
static const char other[] = "a program";
static const char third[] = "a third program";

// The functions that enter a card, each as a call that says whether
// anything came of it.
static const struct card_memory piece = {0x5000, 64};

static bool call_allocate(struct card *card)
{
    struct card_memory memory = {5, 5};
    const bool allocated = card_allocate(card, &memory, 64);

    return allocated || memory.address != 0 || memory.bytes != 0;
}

static bool call_free(struct card *card)
{
    card_free(card, piece);
    return false;
}

static bool call_write(struct card *card)
{
    const uint8_t bytes[8] = {0};

    return card_write(card, piece, bytes, sizeof bytes);
}

static bool call_read(struct card *card)
{
    uint8_t bytes[8];

    return card_read(card, bytes, piece, sizeof bytes);
}

static bool call_wait(struct card *card)
{
    return card_wait(card);
}

static const struct {
    char letter;
    bool (*call)(struct card *);
} entering[] = {
    {'a', call_allocate}, {'z', call_free}, {'>', call_write},
    {'<', call_read},     {'w', call_wait},
};

// Whether nothing comes of any function, without a call of the driver.
static bool does_nothing(struct card *card)
{
    const int failure = card->failure;
    struct card_memory memory = {5, 5};
    bool nothing = true;

    for (size_t c = 0; c < COUNT(entering); c++) {
        nothing &= !entering[c].call(card);
    }
    nothing &= !card_allocate(card, &memory, 0) && memory.address == 0 && memory.bytes == 0;
    nothing &= !card_write(card, piece, nullptr, 0);
    nothing &= !card_read(card, nullptr, piece, 0);
    nothing &= !card_run(card, program, "one", 1, 1, nullptr, 0);
    return nothing && logged("", nullptr) && card->failure == failure;
}

// The memory of a card, with a driver that works: every function makes the
// context of its card current for its one call, and passes on what it was
// given.
static void test_memory(void)
{
    struct card card;
    struct card second;
    struct card_memory memory = {5, 5};
    uint8_t bytes[80] = {0};

    start();
    open_card(&card, 0);
    open_card(&second, 1);
    CHECK(card.context == &contexts[0] && second.context == &contexts[1]);

    CHECK(card_allocate(&card, &memory, 100));
    CHECK(logged("(a)", card.context));
    CHECK(driver.allocated == 100 && memory.address == 0x7000 && memory.bytes == 100);
    // No bytes take no call.
    CHECK(card_allocate(&card, &memory, 0));
    CHECK(logged("", nullptr) && memory.address == 0 && memory.bytes == 0);
    // The answer of a card that has no room is no failure.
    memory = (struct card_memory){5, 5};
    fail('a', 0, 2);
    CHECK(!card_allocate(&card, &memory, 100));
    CHECK(logged("(a)", card.context) && memory.address == 0 && memory.bytes == 0);
    CHECK(card.failure == 0);

    CHECK(card_write(&second, piece, bytes, 60));
    CHECK(logged("(>)", second.context));
    CHECK(driver.written_to == 0x5000 && driver.written_from == bytes && driver.written == 60);
    CHECK(card_write(&second, piece, nullptr, 0));
    CHECK(logged("", nullptr));

    memset(bytes, 0, sizeof bytes);
    CHECK(card_read(&card, bytes, piece, 60));
    CHECK(logged("(<)", card.context));
    CHECK(driver.read_to == bytes && driver.read_from == 0x5000 && driver.read == 60);
    CHECK(all_bytes(bytes, 60, 0x33) && all_bytes(bytes + 60, 20, 0));
    CHECK(card_read(&card, nullptr, piece, 0));
    CHECK(logged("", nullptr));

    card_free(&second, piece);
    CHECK(logged("(z)", second.context) && driver.freed == 0x5000);
    card_free(&second, (struct card_memory){0x5000, 0});
    CHECK(logged("", nullptr));

    CHECK(card_wait(&card));
    CHECK(logged("(w)", card.context));
    CHECK(card_wait(&second));
    CHECK(logged("(w)", second.context));
    CHECK(card.failure == 0 && second.failure == 0);
}

// A card fails over any call that the driver answers with an error: the
// one that makes its context current, after which nothing else is called;
// the call that the function is for; and the one that ends its context
// being current. Any answer but zero is an error, the smallest too, and
// the one of a card without room is an error of every call but the
// allocation. The first such answer is kept, and from then on no function
// calls the driver.
static void test_failed(void)
{
    static const int answers[3] = {7, 1, 2};

    for (size_t c = 0; c < COUNT(entering); c++) {
        const char whole[] = {'(', entering[c].letter, ')', 0};
        struct card card;

        for (size_t place = 0; place < 3; place++) {
            start();
            open_card(&card, 0);
            fail(whole[place], 0, answers[place]);
            CHECK(!entering[c].call(&card));
            if (place == 2) {
                still_current(card.context);
            }
            CHECK(logged(place == 0 ? "(" : whole, place == 0 ? nullptr : card.context));
            CHECK(card.failure == answers[place]);
            CHECK(does_nothing(&card));
        }

        start();
        open_card(&card, 0);
        fail(entering[c].letter, 0, 4);
        fail(')', 0, 9);
        CHECK(!entering[c].call(&card));
        CHECK(card.failure == 4);
        still_current(card.context);
        CHECK(logged(whole, card.context));
        CHECK(does_nothing(&card));
    }
}

// Running an entry. The first run of a program loads it, and the first run
// of an entry finds the entry and asks for its parameters; after that the
// card has the entry ready, and a run is one launch. A program is known by
// the address of its text, an entry by its name.
static void test_run(void)
{
    static const uint64_t first[3] = {11, 22, 33};
    static const uint64_t second[3] = {44, 55, 66};
    static const struct {
        char letter;
        size_t before;
        const char *calls;
        bool launched;
    } failures[] = {
        {'(', 0, "(", false},          {'m', 0, "(m)", false},
        {'f', 0, "(mf)", false},       {'p', 0, "(mfp)", false},
        {'q', 0, "(mfpq)", false},     {'q', 2, "(mfpqqq)", false},
        {'l', 0, "(mfpqqql)", false},  {')', 0, "(mfpqqql)", true},
    };
    char name[] = "one";
    struct card card;

    start();
    open_card(&card, 1);
    driver.parameters = 3;
    CHECK(card_run(&card, program, "one", 5, 7, first, 3));
    CHECK(logged("(mfpqqql)", card.context));
    CHECK(driver.image == program && driver.options == 0 && driver.option_names == nullptr &&
          driver.option_values == nullptr);
    CHECK(driver.function_module == &modules[0] && strcmp(driver.function_name, "one") == 0);
    CHECK(driver.counted == &functions[0] && driver.asked == 3);
    CHECK(driver.launched == &functions[0]);
    CHECK(driver.grid[0] == 5 && driver.grid[1] == 1 && driver.grid[2] == 1);
    CHECK(driver.block[0] == 7 && driver.block[1] == 1 && driver.block[2] == 1);
    CHECK(driver.shared == 0 && driver.stream == nullptr && driver.extra == nullptr);
    CHECK(memcmp(driver.values, first, sizeof first) == 0);
    CHECK(card.entries_count == 1);

    // Again, with the name at another address, and with the most blocks
    // and threads.
    CHECK(card_run(&card, program, name, CARD_BLOCKS, CARD_THREADS, second, 3));
    CHECK(logged("(l)", card.context));
    CHECK(driver.launched == &functions[0]);
    CHECK(driver.grid[0] == 2147483647 && driver.block[0] == 1024);
    CHECK(memcmp(driver.values, second, sizeof second) == 0);

    // Another entry of the program, and that entry of another program.
    driver.parameters = 0;
    CHECK(card_run(&card, program, "two", 1, 1, nullptr, 0));
    CHECK(logged("(fpl)", card.context));
    CHECK(driver.function_module == &modules[0] && strcmp(driver.function_name, "two") == 0);
    CHECK(driver.launched == &functions[1]);
    CHECK(card_run(&card, other, "two", 1, 1, nullptr, 0));
    CHECK(logged("(mfpl)", card.context));
    CHECK(driver.image == other && driver.function_module == &modules[1]);
    CHECK(driver.launched == &functions[2]);
    CHECK(card_run(&card, other, "one", 1, 1, nullptr, 0));
    CHECK(logged("(fpl)", card.context));
    CHECK(driver.function_module == &modules[1] && driver.launched == &functions[3]);
    CHECK(card.entries_count == 4);

    // Each of the four is ready.
    CHECK(card_run(&card, program, "two", 1, 1, nullptr, 0));
    CHECK(logged("(l)", card.context) && driver.launched == &functions[1]);
    CHECK(card_run(&card, other, "two", 1, 1, nullptr, 0));
    CHECK(logged("(l)", card.context) && driver.launched == &functions[2]);
    CHECK(card_run(&card, other, "one", 1, 1, nullptr, 0));
    CHECK(logged("(l)", card.context) && driver.launched == &functions[3]);
    driver.parameters = 3;
    CHECK(card_run(&card, program, "one", 1, 1, first, 3));
    CHECK(logged("(l)", card.context) && driver.launched == &functions[0]);
    CHECK(card.entries_count == 4 && card.failure == 0);

    // What lies behind the entries that a card has is none of them: an
    // entry there is not ready, and its program is not loaded.
    card.entries[4] = (struct card_entry){third, "six", &modules[3], &functions[19]};
    driver.parameters = 0;
    CHECK(card_run(&card, third, "six", 1, 1, nullptr, 0));
    CHECK(logged("(mfpl)", card.context));
    CHECK(driver.image == third && driver.function_module == &modules[2]);
    CHECK(driver.launched == &functions[4] && card.entries_count == 5);

    // The card fails over each call in turn. An entry is ready once all
    // was asked about it, launched or not.
    for (size_t c = 0; c < COUNT(failures); c++) {
        start();
        open_card(&card, 0);
        driver.parameters = 3;
        fail(failures[c].letter, failures[c].before, 7);
        CHECK(!card_run(&card, program, "one", 1, 1, first, 3));
        if (failures[c].letter == ')') {
            still_current(card.context);
        }
        CHECK(logged(failures[c].calls, c == 0 ? nullptr : card.context));
        CHECK(card.failure == 7);
        CHECK((driver.launched != nullptr) == failures[c].launched);
        CHECK(card.entries_count == (c >= 6 ? 1 : 0));
        CHECK(does_nothing(&card));
    }
}

// The calls that are refused: a card that the driver has not, a number of
// parameters that the entry does not declare, an entry whose parameters
// are not of 64 bits, and one entry more than a card keeps.
struct refused {
    size_t index;
    size_t count;
    const char *entry;
    struct card card;
};

static void run_open(void *argument)
{
    const struct refused *const refused = argument;
    struct card card;

    if (!card_open(&card, refused->index)) {
        abort();
    }
}

static void run_entry(void *argument)
{
    struct refused *const refused = argument;
    const uint64_t parameters[CARD_PARAMETERS] = {0};

    if (!card_run(&refused->card, program, refused->entry, 1, 1, parameters, refused->count)) {
        abort();
    }
}

static void test_refused(void)
{
    static const char *const names[CARD_ENTRIES + 1] = {
        "n0", "n1", "n2", "n3", "n4", "n5", "n6", "n7", "n8",
        "n9", "n10", "n11", "n12", "n13", "n14", "n15", "n16",
    };
    struct refused refused = {.index = 1, .count = 3, .entry = "one"};

    start();
    CHECK(!check_aborts(run_open, &refused));
    refused.index = 2;
    CHECK(check_aborts(run_open, &refused));

    open_card(&refused.card, 0);
    driver.parameters = 3;
    CHECK(!check_aborts(run_entry, &refused));
    driver.parameters = 2;
    CHECK(check_aborts(run_entry, &refused));
    driver.parameters = 4;
    CHECK(check_aborts(run_entry, &refused));
    driver.parameters = 3;
    driver.parameter_bytes = 4;
    CHECK(check_aborts(run_entry, &refused));
    driver.parameter_bytes = 16;
    CHECK(check_aborts(run_entry, &refused));
    driver.parameter_bytes = 8;

    // As many entries as a card keeps, and then one more. Those that it
    // has stay ready.
    driver.parameters = 0;
    refused.count = 0;
    for (size_t i = 0; i < CARD_ENTRIES; i++) {
        CHECK(card_run(&refused.card, program, names[i], 1, 1, nullptr, 0));
        CHECK(logged(i == 0 ? "(mfpl)" : "(fpl)", refused.card.context));
    }
    CHECK(refused.card.entries_count == CARD_ENTRIES);
    refused.entry = names[CARD_ENTRIES];
    CHECK(check_aborts(run_entry, &refused));
    refused.entry = names[CARD_ENTRIES - 1];
    CHECK(!check_aborts(run_entry, &refused));
    CHECK(card_run(&refused.card, program, names[0], 1, 1, nullptr, 0));
    CHECK(logged("(l)", refused.card.context) && driver.launched == &functions[0]);
    CHECK(refused.card.failure == 0);
}

void test_card_parts(void)
{
#if defined(CARD_DRIVER)
    // This copy of the module never starts the driver of the machine: its
    // one start is spent on nothing.
    call_once(&card_driver_once, no_start);
    test_bound();
    test_listed();
#endif
    test_opened();
    test_memory();
    test_failed();
    test_run();
    test_refused();
}
