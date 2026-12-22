// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "card.h"

#include "check.h"
#include "suites.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <threads.h>

// The numbers of the module.
static_assert(CARD_NAME_BYTES == 64 && CARD_ENTRIES == 16 && CARD_PARAMETERS == 16);
static_assert(CARD_THREADS == 1024 && CARD_BLOCKS == 2147483647);

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

enum : size_t {
    // The numbers that the programs of the tests write: one for each
    // thread of the largest block, and then some that no thread writes.
    NUMBERS = CARD_THREADS,
    GUARD = 8,
    // The bytes that the tests of the memory move.
    BYTES = 1000,
};

enum : uint64_t { UNWRITTEN = 0x5c5c5c5c5c5c5c5c };

// The programs of the tests. A thread works on the number of its own
// place among all threads of a run.
#define HEAD                                                                                       \
    ".version 8.8\n"                                                                               \
    ".target sm_120a\n"                                                                            \
    ".address_size 64\n"

#define PLACE                                                                                      \
    ".reg .u32 %thread, %block, %threads;\n"                                                       \
    ".reg .u64 %index, %out, %x, %y, %z;\n"                                                        \
    "mov.u32 %thread, %tid.x;\n"                                                                   \
    "mov.u32 %block, %ctaid.x;\n"                                                                  \
    "mov.u32 %threads, %ntid.x;\n"                                                                 \
    "mad.lo.u32 %thread, %block, %threads, %thread;\n"                                             \
    "cvt.u64.u32 %index, %thread;\n"                                                               \
    "ld.param.u64 %out, [p_out];\n"                                                                \
    "ld.param.u64 %x, [p_x];\n"                                                                    \
    "ld.param.u64 %y, [p_y];\n"                                                                    \
    "shl.b64 %z, %index, 3;\n"                                                                     \
    "add.u64 %out, %out, %z;\n"

#define PARAMETER(k) ", .param .u64 p" #k

#define STORED(k)                                                                                  \
    "ld.param.u64 %x, [p" #k "];\n"                                                                \
    "st.global.u64 [%out+8*" #k "], %x;\n"

#define FIFTEEN(EACH)                                                                              \
    EACH(0) EACH(1) EACH(2) EACH(3) EACH(4) EACH(5) EACH(6) EACH(7) EACH(8) EACH(9) EACH(10)       \
    EACH(11) EACH(12) EACH(13) EACH(14)

static const char program[] =
    HEAD
    // Number i becomes x + y * i.
    ".visible .entry numbers(.param .u64 p_out, .param .u64 p_x, .param .u64 p_y)\n"
    "{\n"
    PLACE
    "mad.lo.u64 %x, %y, %index, %x;\n"
    "st.global.u64 [%out], %x;\n"
    "ret;\n"
    "}\n"
    // Number i becomes itself times x, and y.
    ".visible .entry changed(.param .u64 p_out, .param .u64 p_x, .param .u64 p_y)\n"
    "{\n"
    PLACE
    "ld.global.u64 %z, [%out];\n"
    "mad.lo.u64 %z, %z, %x, %y;\n"
    "st.global.u64 [%out], %z;\n"
    "ret;\n"
    "}\n"
    // The fifteen parameters after the first become the numbers from the
    // first on.
    ".visible .entry fifteen(.param .u64 p_out" FIFTEEN(PARAMETER) ")\n"
    "{\n"
    ".reg .u64 %out, %x;\n"
    "ld.param.u64 %out, [p_out];\n"
    FIFTEEN(STORED)
    "ret;\n"
    "}\n"
    ".visible .entry nothing()\n"
    "{\n"
    "ret;\n"
    "}\n"
    // Number i becomes the number that it has at x, and what a sum comes
    // to after y turns: the thread reads its number when it has made all
    // of them.
    ".visible .entry late(.param .u64 p_out, .param .u64 p_x, .param .u64 p_y)\n"
    "{\n"
    ".reg .pred %again;\n"
    PLACE
    "add.u64 %x, %x, %z;\n"
    "mov.u64 %z, 1;\n"
    "L_turn:\n"
    "mul.lo.u64 %z, %z, 6364136223846793005;\n"
    "add.u64 %z, %z, 1442695040888963407;\n"
    "sub.u64 %y, %y, 1;\n"
    "setp.ne.u64 %again, %y, 0;\n"
    "@%again bra L_turn;\n"
    "ld.global.u64 %x, [%x];\n"
    "add.u64 %x, %x, %z;\n"
    "st.global.u64 [%out], %x;\n"
    "ret;\n"
    "}\n";

// A second program, with an entry that has the name of one of the first:
// here number i becomes x - y * i.
#define EMPTY(name) ".visible .entry " name "()\n{\nret;\n}\n"

static const char other[] =
    HEAD
    ".visible .entry numbers(.param .u64 p_out, .param .u64 p_x, .param .u64 p_y)\n"
    "{\n"
    PLACE
    "mul.lo.u64 %y, %y, %index;\n"
    "sub.u64 %x, %x, %y;\n"
    "st.global.u64 [%out], %x;\n"
    "ret;\n"
    "}\n"
    EMPTY("e0") EMPTY("e1") EMPTY("e2") EMPTY("e3") EMPTY("e4") EMPTY("e5") EMPTY("e6")
    EMPTY("e7") EMPTY("e8") EMPTY("e9");

// The entries of the second program that do nothing: with the six others
// of the tests, as many as a card keeps.
static const char *const empty[] = {"e0", "e1", "e2", "e3", "e4", "e5", "e6", "e7", "e8", "e9"};

static_assert(6 + COUNT(empty) == CARD_ENTRIES);

static uint64_t numbers[NUMBERS + GUARD];
static uint64_t expected[NUMBERS + GUARD];

// A card that has failed, for the calls that are to leave the driver alone:
// such a card is not entered.
static struct card failed_card(void)
{
    return (struct card){.failure = 1};
}

// Runs an entry on the numbers at the start of a piece of memory.
static bool run(struct card *card, const char *text, const char *entry, size_t blocks,
                size_t threads, struct card_memory out, uint64_t x, uint64_t y)
{
    const uint64_t parameters[3] = {out.address, x, y};

    return card_run(card, text, entry, blocks, threads, parameters, 3);
}

// Whether the numbers on the card are the expected ones, those that no
// thread was to write included.
static bool numbers_are(struct card *card, struct card_memory out)
{
    memset(numbers, 0, sizeof numbers);
    return card_read(card, numbers, out, sizeof numbers) &&
           memcmp(numbers, expected, sizeof numbers) == 0;
}

// The memory of a card: what is written is what is read, at the place that
// it was written to and nowhere else.
static void test_memory(struct card *card)
{
    struct card_memory memory;
    struct card_memory none;
    uint8_t written[BYTES];
    uint8_t read[BYTES + 1];

    CHECK(card_allocate(card, &memory, BYTES));
    CHECK(memory.bytes == BYTES && memory.address != 0);
    fill_pattern(written, BYTES);
    CHECK(card_write(card, memory, written, BYTES));
    memset(read, 0, sizeof read);
    read[BYTES] = 0x77;
    CHECK(card_read(card, read, memory, BYTES));
    CHECK(memcmp(read, written, BYTES) == 0 && read[BYTES] == 0x77);

    // A part of the piece: the bytes around it stay.
    const struct card_memory part = card_part(memory, 300, 100);

    CHECK(part.address == memory.address + 300 && part.bytes == 100);
    memset(written + 300, 0xee, 100);
    CHECK(card_write(card, part, written + 300, 100));
    CHECK(card_read(card, read, memory, BYTES));
    CHECK(memcmp(read, written, BYTES) == 0);
    // Fewer bytes than a part has, to its start and from it.
    memset(written + 990, 0x11, 7);
    CHECK(card_write(card, card_part(memory, 990, 10), written + 990, 7));
    memset(read, 0, sizeof read);
    CHECK(card_read(card, read, card_part(memory, 985, 15), 12));
    CHECK(memcmp(read, written + 985, 12) == 0 && read[12] == 0);
    CHECK(card_read(card, read, memory, BYTES));
    CHECK(memcmp(read, written, BYTES) == 0);

    // No bytes: nothing is copied, whatever the pointer, and nothing is
    // allocated or freed.
    const struct card_memory end = card_part(memory, BYTES, 0);

    CHECK(end.address == memory.address + BYTES && end.bytes == 0);
    CHECK(card_write(card, end, nullptr, 0));
    CHECK(card_read(card, nullptr, end, 0));
    none = memory;
    CHECK(card_allocate(card, &none, 0));
    CHECK(none.bytes == 0 && none.address == 0);
    card_free(card, none);
    CHECK(card->failure == 0);

    // More than the card has: the card is none the worse for it.
    none = memory;
    CHECK(!card_allocate(card, &none, card->bytes + 1));
    CHECK(none.bytes == 0 && none.address == 0);
    CHECK(card->failure == 0);
    CHECK(card_read(card, read, memory, BYTES));
    CHECK(memcmp(read, written, BYTES) == 0);
    card_free(card, memory);
    CHECK(card->failure == 0);

    // What is freed can be allocated again: pieces that together are
    // several times the memory of the card, one after another. Where the
    // card has no room for the first of them, there is nothing to see.
    const size_t piece = card->bytes / 64;

    if (card_allocate(card, &memory, piece)) {
        bool allocated = true;

        for (size_t i = 0; i < 200; i++) {
            card_free(card, memory);
            allocated &= card_allocate(card, &memory, piece);
        }
        CHECK(allocated);
        card_free(card, memory);
    } else {
        printf("skip freed memory on %s: it has no sixty-fourth of its memory free\n",
               card->name);
    }
    CHECK(card->failure == 0);
}

// Programs: every thread of every block runs, with the parameters as they
// were given, and the programs run in the order in which they were started.
static void test_programs(struct card *card)
{
    static const size_t blocks[] = {1, 1, 3, NUMBERS, 4, 1};
    static const size_t threads[] = {1, NUMBERS, 96, 1, 256, 2};
    const uint64_t first = 0x0123456789abcdef;
    const uint64_t step = 0x100000007;
    struct card_memory out;

    static_assert(3 * 96 <= NUMBERS && 4 * 256 == NUMBERS);
    CHECK(card_allocate(card, &out, sizeof numbers));
    for (size_t shape = 0; shape < COUNT(blocks); shape++) {
        const size_t count = blocks[shape] * threads[shape];

        for (size_t i = 0; i < NUMBERS + GUARD; i++) {
            expected[i] = i < count ? ((first + step * i) * 3 + 5) * step + first : UNWRITTEN;
            numbers[i] = UNWRITTEN;
        }
        CHECK(card_write(card, out, numbers, sizeof numbers));
        // None of the three waits for the one before it.
        CHECK(run(card, program, "numbers", blocks[shape], threads[shape], out, first, step));
        CHECK(run(card, program, "changed", blocks[shape], threads[shape], out, 3, 5));
        CHECK(run(card, program, "changed", blocks[shape], threads[shape], out, step, first));
        CHECK(numbers_are(card, out));
        CHECK(card_wait(card));
    }

    // The entry of that name in the other program, and then again the one
    // of the first.
    for (size_t i = 0; i < NUMBERS; i++) {
        expected[i] = first - step * i;
    }
    CHECK(run(card, other, "numbers", 1, NUMBERS, out, first, step));
    CHECK(numbers_are(card, out));
    for (size_t i = 0; i < NUMBERS; i++) {
        expected[i] = step + first * i;
    }
    CHECK(run(card, program, "numbers", 1, NUMBERS, out, step, first));
    CHECK(numbers_are(card, out));

    // As many parameters as an entry may have, and none.
    uint64_t parameters[CARD_PARAMETERS];

    parameters[0] = out.address;
    for (size_t i = 1; i < CARD_PARAMETERS; i++) {
        parameters[i] = first * i + (step << i);
        expected[i - 1] = parameters[i];
    }
    CHECK(card_run(card, program, "fifteen", 1, 1, parameters, CARD_PARAMETERS));
    CHECK(card_run(card, program, "nothing", 2, 3, nullptr, 0));
    CHECK(numbers_are(card, out));

    // As many entries as a card keeps, each run once more when all are
    // there.
    for (size_t round = 0; round < 2; round++) {
        for (size_t i = 0; i < COUNT(empty); i++) {
            CHECK(card_run(card, other, empty[i], 1, 1, nullptr, 0));
        }
    }
    CHECK(card->entries_count == CARD_ENTRIES);
    CHECK(card_run(card, program, "nothing", 1, 1, nullptr, 0));
    for (size_t i = 0; i < NUMBERS; i++) {
        expected[i] = 9 + 4 * i;
    }
    CHECK(run(card, program, "numbers", NUMBERS, 1, out, 9, 4));
    CHECK(numbers_are(card, out));
    CHECK(card_wait(card));
    card_free(card, out);
    CHECK(card->failure == 0);
}

// What is asked of a card waits for the programs that were started. One
// of them is still at work, and has not read its numbers yet, when they
// are written anew, and when their memory is freed and what is allocated
// next, which may well be the same memory, is written: it reads what was
// there when it was started.
static void test_order(struct card *card)
{
    enum : uint64_t { TURNS = 1 << 18 };
    static uint64_t others[NUMBERS];
    const size_t bytes = NUMBERS * sizeof(uint64_t);
    struct card_memory in;
    struct card_memory out;
    uint64_t sum = 1;

    for (uint64_t turn = 0; turn < TURNS; turn++) {
        sum = sum * UINT64_C(6364136223846793005) + UINT64_C(1442695040888963407);
    }
    CHECK(card_allocate(card, &in, bytes));
    CHECK(card_allocate(card, &out, sizeof numbers));
    for (size_t round = 0; round < 3; round++) {
        for (size_t i = 0; i < NUMBERS + GUARD; i++) {
            expected[i] = UNWRITTEN;
        }
        CHECK(card_write(card, out, expected, sizeof expected));
        for (size_t i = 0; i < NUMBERS; i++) {
            numbers[i] = 77 * i + round;
            others[i] = ~numbers[i];
            expected[i] = numbers[i] + sum;
        }
        CHECK(card_write(card, in, numbers, bytes));
        CHECK(run(card, program, "late", 1, NUMBERS, out, in.address, TURNS));
        if (round == 1) {
            CHECK(card_write(card, in, others, bytes));
        } else if (round == 2) {
            card_free(card, in);
            CHECK(card_allocate(card, &in, bytes));
            CHECK(card_write(card, in, others, bytes));
        }
        CHECK(numbers_are(card, out));
    }
    card_free(card, in);
    card_free(card, out);
    CHECK(card->failure == 0);
}

// Whether every function refuses a card.
static bool does_nothing(struct card *card)
{
    struct card_memory memory = {.address = 4096, .bytes = 64};
    struct card_memory piece = memory;
    uint8_t bytes[8] = {0};
    const int failure = card->failure;
    bool nothing = !card_allocate(card, &piece, 64) && piece.bytes == 0 && piece.address == 0;

    nothing &= !card_allocate(card, &piece, 0);
    nothing &= !card_write(card, memory, bytes, sizeof bytes);
    nothing &= !card_write(card, memory, bytes, 0);
    nothing &= !card_read(card, bytes, memory, sizeof bytes);
    nothing &= !card_read(card, bytes, memory, 0);
    nothing &= !card_run(card, program, "nothing", 1, 1, nullptr, 0);
    nothing &= !card_wait(card);
    card_free(card, memory);
    return nothing && card->failure == failure;
}

// A card fails over what its driver does not take, and does nothing after
// that. Another object for the same card is none the worse.
static void test_failure(size_t index, struct card *beside)
{
    static const char *const texts[] = {"this is no program", program};
    static const char *const entries[] = {"nothing", "missing"};

    for (size_t c = 0; c < COUNT(texts); c++) {
        struct card card;
        struct card_memory memory;

        if (!card_open(&card, index)) {
            CHECK(false);
            return;
        }
        CHECK(card_allocate(&card, &memory, 64));
        CHECK(!card_run(&card, texts[c], entries[c], 1, 1, nullptr, 0));
        CHECK(card.failure != 0);
        CHECK(does_nothing(&card));
        CHECK(card_run(beside, program, "nothing", 1, 1, nullptr, 0));
        CHECK(card_wait(beside) && beside->failure == 0);
        card_close(&card);
    }
}

static void test_card_at(size_t index, bool strict)
{
    struct card card;

    memset(&card, 0xa5, sizeof card);
    if (!card_open(&card, index)) {
        // The driver may keep a card for another process. Then all of the
        // object is zeros.
        CHECK(!strict);
        CHECK(all_bytes((const uint8_t *)&card, sizeof card, 0));
        printf("skip card %zu: its driver does not give it out\n", index);
        return;
    }
    CHECK(card.name[0] != 0 && memchr(card.name, 0, CARD_NAME_BYTES) != nullptr);
    CHECK(card.bytes >= (size_t)1 << 30);
    CHECK(card.failure == 0 && card.entries_count == 0);
    test_memory(&card);
    test_order(&card);
    test_programs(&card);
    test_failure(index, &card);
    CHECK(card.failure == 0);
    card_close(&card);
    CHECK(all_bytes((const uint8_t *)&card, sizeof card, 0));
    // A card that is closed can be closed.
    card_close(&card);
    CHECK(all_bytes((const uint8_t *)&card, sizeof card, 0));
}

// Cards at work in several threads at once, each of them in one thread. A
// card is opened by one thread and works in a second; the first reads what
// the second left there, and closes it. With fewer cards than threads, a
// card is opened more than once.
enum : size_t { WORKERS = 4, ROUNDS = 64 };

struct worker {
    struct card card;
    struct card_memory out;
    uint64_t first;
    uint64_t numbers[NUMBERS];
    bool good;
};

// Number i of a worker after the given round.
static uint64_t worked(const struct worker *worker, size_t round, size_t i)
{
    return (worker->first + round + (2 * round + 1) * i) * 3 + round;
}

static bool worked_all(struct worker *worker, size_t round)
{
    bool good = card_read(&worker->card, worker->numbers, worker->out, sizeof worker->numbers);

    for (size_t i = 0; i < NUMBERS; i++) {
        good &= worker->numbers[i] == worked(worker, round, i);
    }
    return good;
}

static int work(void *argument)
{
    struct worker *const worker = argument;
    struct card *const card = &worker->card;
    bool good = true;

    for (size_t round = 0; round < ROUNDS && good; round++) {
        card_free(card, worker->out);
        good = card_allocate(card, &worker->out, sizeof worker->numbers) &&
               run(card, program, "numbers", 4, 256, worker->out, worker->first + round,
                   2 * round + 1) &&
               run(card, program, "changed", 4, 256, worker->out, 3, round) &&
               worked_all(worker, round);
    }
    worker->good = good;
    return 0;
}

static void test_threads(size_t count, bool strict)
{
    static struct worker workers[WORKERS];
    thrd_t threads[WORKERS];
    size_t opened = 0;
    size_t started = 0;

    while (opened < WORKERS) {
        workers[opened] = (struct worker){.first = 1000003 * (opened + 1)};
        if (!card_open(&workers[opened].card, opened % count)) {
            break;
        }
        opened++;
    }
    CHECK(opened == WORKERS || !strict);
    while (started < opened &&
           thrd_create(&threads[started], work, &workers[started]) == thrd_success) {
        started++;
    }
    CHECK(started == opened);
    for (size_t i = 0; i < started; i++) {
        CHECK(thrd_join(threads[i], nullptr) == thrd_success);
        CHECK(workers[i].good);
        memset(workers[i].numbers, 0, sizeof workers[i].numbers);
        CHECK(worked_all(&workers[i], ROUNDS - 1));
        card_free(&workers[i].card, workers[i].out);
        CHECK(workers[i].card.failure == 0);
    }
    for (size_t i = 0; i < opened; i++) {
        card_close(&workers[i].card);
    }
}

// The calls that are refused. Each is made with a card that has failed,
// which a call that is not refused leaves at once, without its driver.
struct refused {
    size_t index;
    struct card_memory memory;
    size_t at;
    size_t bytes;
    size_t blocks;
    size_t threads;
    size_t count;
    size_t entries;
    size_t entry;
};

static void run_open(void *argument)
{
    const struct refused *const refused = argument;
    struct card card;

    if (card_open(&card, refused->index)) {
        card_close(&card);
    }
}

static void run_part(void *argument)
{
    const struct refused *const refused = argument;
    volatile struct card_memory part = card_part(refused->memory, refused->at, refused->bytes);

    (void)part;
}

static void run_write(void *argument)
{
    const struct refused *const refused = argument;
    struct card card = failed_card();
    uint8_t bytes[16] = {0};

    if (card_write(&card, refused->memory, bytes, refused->bytes)) {
        abort();
    }
}

static void run_read(void *argument)
{
    const struct refused *const refused = argument;
    struct card card = failed_card();
    uint8_t bytes[16];

    if (card_read(&card, bytes, refused->memory, refused->bytes)) {
        abort();
    }
}

// A card with some entries, the first of the names below, and a run of the
// one that is named.
static const char *const names[CARD_ENTRIES + 1] = {"n0", "n1", "n2",  "n3",  "n4",  "n5",
                                                    "n6", "n7", "n8",  "n9",  "n10", "n11",
                                                    "n12", "n13", "n14", "n15", "n16"};

static void run_run(void *argument)
{
    const struct refused *const refused = argument;
    struct card card = failed_card();
    const uint64_t parameters[CARD_PARAMETERS + 1] = {0};

    for (size_t i = 0; i < refused->entries; i++) {
        card.entries[i] = (struct card_entry){.program = other, .name = names[i]};
    }
    card.entries_count = refused->entries;
    if (card_run(&card, other, names[refused->entry], refused->blocks, refused->threads,
                 parameters, refused->count)) {
        abort();
    }
}

static void test_refused(void)
{
    struct refused refused = {
        .memory = {.address = 4096, .bytes = 16},
        .blocks = 1,
        .threads = 1,
    };

    // A card that the machine has not. One that it has is opened by the
    // process that forks, never by the one that was forked: the driver is
    // good for one of the two.
    refused.index = card_count();
    CHECK(card_count() == refused.index);
    CHECK(check_aborts(run_open, &refused));
    refused.index = SIZE_MAX;
    CHECK(check_aborts(run_open, &refused));

    // A part that is not within its piece.
    static const size_t parts[][3] = {{0, 16, 0}, {16, 0, 0}, {5, 11, 0}, {0, 17, 1},
                                      {17, 0, 1}, {5, 12, 1}, {16, 1, 1}, {1, SIZE_MAX, 1}};

    for (size_t c = 0; c < COUNT(parts); c++) {
        refused.at = parts[c][0];
        refused.bytes = parts[c][1];
        CHECK(check_aborts(run_part, &refused) == (parts[c][2] != 0));
    }

    // More bytes than the piece has.
    refused.bytes = 16;
    CHECK(!check_aborts(run_write, &refused));
    CHECK(!check_aborts(run_read, &refused));
    refused.bytes = 17;
    CHECK(check_aborts(run_write, &refused));
    CHECK(check_aborts(run_read, &refused));

    // No blocks and too many, no threads and too many, too many
    // parameters.
    CHECK(!check_aborts(run_run, &refused));
    refused.blocks = 0;
    CHECK(check_aborts(run_run, &refused));
    refused.blocks = CARD_BLOCKS;
    CHECK(!check_aborts(run_run, &refused));
    refused.blocks = CARD_BLOCKS + 1;
    CHECK(check_aborts(run_run, &refused));
    refused.blocks = 1;
    refused.threads = 0;
    CHECK(check_aborts(run_run, &refused));
    refused.threads = CARD_THREADS;
    CHECK(!check_aborts(run_run, &refused));
    refused.threads = CARD_THREADS + 1;
    CHECK(check_aborts(run_run, &refused));
    refused.threads = 1;
    refused.count = CARD_PARAMETERS;
    CHECK(!check_aborts(run_run, &refused));
    refused.count = CARD_PARAMETERS + 1;
    CHECK(check_aborts(run_run, &refused));
    refused.count = 0;

    // An entry that a card has not, where it keeps one fewer than it can
    // and where it keeps all that it can; and one that it has, there.
    refused.entry = CARD_ENTRIES;
    refused.entries = CARD_ENTRIES - 1;
    CHECK(!check_aborts(run_run, &refused));
    refused.entries = CARD_ENTRIES;
    CHECK(check_aborts(run_run, &refused));
    refused.entry = CARD_ENTRIES - 1;
    CHECK(!check_aborts(run_run, &refused));
}

void test_card(void)
{
    // A card that the tests were told of has to open.
    const bool strict = getenv("FLOWCOIN_CARDS") != nullptr;
    const size_t count = check_cards();
    struct card failed = failed_card();

    test_refused();
    CHECK(does_nothing(&failed));
    if (count == 0) {
        printf("skip the cards: there is none to test with\n");
        return;
    }
    for (size_t index = 0; index < count; index++) {
        test_card_at(index, strict);
    }
    test_threads(count, strict);
}
