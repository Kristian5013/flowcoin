// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

// Tests of the parts of nvfp4.c. Every back end returns the same bytes, so
// no test of what the functions return can tell which of them ran: here
// the choice itself is looked at. And the parts that are written twice,
// for every processor and for AVX2, are set against each other directly,
// with every number of groups and of vectors that the code for AVX2 takes
// a way of its own for. The bytes that a matrix has in the memory of a
// card are no one's but the module's, and are looked at here as well, and
// so is the integer that a thread of a card takes a float for.
//
// So this file is nvfp4.c with tests after it. The functions that nvfp4.c
// offers are renamed here, to leave the names to the core that the other
// tests call.
#define nvfp4_valid nvfp4_parts_valid
#define nvfp4_quantize nvfp4_parts_quantize
#define nvfp4_values nvfp4_parts_values
#define nvfp4_sums nvfp4_parts_sums
#define nvfp4_product nvfp4_parts_product
#define nvfp4_float nvfp4_parts_float
#define nvfp4_card_put nvfp4_parts_card_put
#define nvfp4_card_get nvfp4_parts_card_get
#define nvfp4_card_sums nvfp4_parts_card_sums
#define nvfp4_card_product nvfp4_parts_card_product

#include "nvfp4.c"

#include "check.h"
#include "keccak.h"
#include "suites.h"

#if defined(CPU_X86_64)

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

enum : size_t {
    // The scales of a group.
    SCALES = NVFP4_GROUP / NVFP4_BLOCK,
    // The most vectors and the longest that a matrix has here.
    VECTORS = 21,
    LENGTH = 576,
};

// The random inputs: a stream of SHAKE256, the same in every run.
static struct keccak stream;

static unsigned random_byte(void)
{
    uint8_t byte;

    keccak_squeeze(&stream, &byte, 1);
    return byte;
}

// The scales of a group that is valid: scales of one of two exponents next
// to each other, with the exponent bits zero for some of the lowest, and
// scales of zero.
static void valid_group(uint8_t scales[static SCALES])
{
    const unsigned base = 1 + random_byte() % 14;

    for (size_t block = 0; block < SCALES; block++) {
        const unsigned byte = random_byte();
        unsigned scale = (base + (byte >> 7)) << 3 | (byte & 7);

        if (byte < 16) {
            scale = 0;
        } else if (base == 1 && byte < 48) {
            scale = byte & 7;
        } else if (scale > NVFP4_SCALE_MAX) {
            scale = NVFP4_SCALE_MAX;
        }
        scales[block] = (uint8_t)scale;
    }
}

// Makes the scales of a group invalid: a byte that is no scale at one of
// its places, or two scales that are two exponents apart and zeros beside
// them, the lower of them at times with its exponent bits zero.
static void invalid_group(uint8_t scales[static SCALES], unsigned kind)
{
    const size_t one = kind % SCALES;
    const size_t other = (one + 1 + kind / SCALES % 3) % SCALES;

    if (kind / (3 * SCALES) % 2 == 0) {
        scales[one] = (uint8_t)(NVFP4_SCALE_MAX + 1 + random_byte() % 129);
        return;
    }
    const unsigned low = random_byte() % 14;
    const unsigned mantissa = low == 0 ? 1 + random_byte() % 7 : random_byte() % 8;

    memset(scales, 0, SCALES);
    scales[one] = (uint8_t)(low << 3 | mantissa);
    scales[other] = (uint8_t)(((low == 0 ? 1 : low) + 2) << 3 | random_byte() % 7);
}

// The check of the scales in vector code is the check of every group: with
// every number of groups up to more than it takes in five steps, all of
// them valid, and then each of them in turn not.
static void test_scales_valid(void)
{
    enum : size_t { GROUPS = 43 };
    uint8_t scales[SCALES * (GROUPS + 1)];
    unsigned kind = 0;

    for (size_t groups = 0; groups <= GROUPS; groups++) {
        bool right = true;

        for (size_t group = 0; group < groups; group++) {
            valid_group(scales + SCALES * group);
        }
        // What lies behind the last group is not looked at.
        memset(scales + SCALES * groups, 0xff, SCALES);
        right &= nvfp4_scales_valid_portable(scales, groups);
        right &= nvfp4_scales_valid_avx2(scales, groups);

        for (size_t group = 0; group < groups; group++) {
            uint8_t kept[SCALES];

            memcpy(kept, scales + SCALES * group, SCALES);
            for (size_t repeat = 0; repeat < 6; repeat++) {
                invalid_group(scales + SCALES * group, kind++);
                right &= !nvfp4_scales_valid_portable(scales, groups);
                right &= !nvfp4_scales_valid_avx2(scales, groups);
                memcpy(scales + SCALES * group, kept, SCALES);
            }
        }
        CHECK(right);
    }

    // Two groups with the same scales, which are not valid, as many groups
    // apart as the vector code takes in a step, or in several: what a step
    // finds does not undo what another found.
    bool refused = true;

    for (size_t group = 0; group < GROUPS; group++) {
        valid_group(scales + SCALES * group);
    }
    for (size_t group = 0; group + 8 < GROUPS; group++) {
        for (size_t apart = 8; group + apart < GROUPS; apart += 8) {
            uint8_t *const one = scales + SCALES * group;
            uint8_t *const other = one + SCALES * apart;
            uint8_t kept[2][SCALES];

            memcpy(kept[0], one, SCALES);
            memcpy(kept[1], other, SCALES);
            for (size_t repeat = 0; repeat < 6; repeat++) {
                invalid_group(one, kind++);
                memcpy(other, one, SCALES);
                refused &= !nvfp4_scales_valid_portable(scales, GROUPS);
                refused &= !nvfp4_scales_valid_avx2(scales, GROUPS);
                memcpy(one, kept[0], SCALES);
                memcpy(other, kept[1], SCALES);
            }
        }
    }
    CHECK(refused);
    CHECK(nvfp4_scales_valid_avx2(scales, GROUPS));

    // Bytes of every kind: the two give the same answer.
    bool same = true;
    unsigned valid = 0;

    for (size_t repeat = 0; repeat < 2000; repeat++) {
        const size_t groups = 1 + random_byte() % GROUPS;

        for (size_t group = 0; group < groups; group++) {
            valid_group(scales + SCALES * group);
            if (random_byte() < 8) {
                keccak_squeeze(&stream, scales + SCALES * group, SCALES);
            }
        }
        const bool answer = nvfp4_scales_valid_portable(scales, groups);

        same &= nvfp4_scales_valid_avx2(scales, groups) == answer;
        valid += answer;
    }
    CHECK(same);
    // Both answers came up.
    CHECK(valid > 200 && valid < 1800);
}

// A matrix of the tests with the memory of its arrays.
struct slot {
    struct nvfp4 matrix;
    uint8_t elements[VECTORS * LENGTH / 2];
    uint8_t scales[VECTORS * LENGTH / NVFP4_BLOCK];
};

static struct nvfp4 *random_matrix(struct slot *slot, size_t rows, size_t length)
{
    assert(rows <= VECTORS && length <= LENGTH && length % NVFP4_GROUP == 0);
    slot->matrix = (struct nvfp4){
        .elements = slot->elements,
        .scales = slot->scales,
        .rows = rows,
        .length = length,
        .exponent = NVFP4_EXPONENT_MIN + (int)(random_byte() % 89),
    };
    for (size_t group = 0; group < rows * length / NVFP4_GROUP; group++) {
        valid_group(slot->scales + SCALES * group);
    }
    keccak_squeeze(&stream, slot->elements, nvfp4_elements_bytes(rows, length));
    return &slot->matrix;
}

// A tile of a product in vector code is the tile of the portable code:
// with every number of vectors on either side, from any place in their
// matrices, over lengths that are quads, groups, and quads with groups
// after them. Both add to what the sums hold, and leave alone the sums of
// vectors that are not asked for.
static void test_tiles(void)
{
    static const size_t lengths[] = {64, 128, 192, 256, 320, 576};
    static struct slot left;
    static struct slot right;

    for (size_t l = 0; l < COUNT(lengths); l++) {
        const struct nvfp4 *const a = random_matrix(&left, VECTORS, lengths[l]);
        const struct nvfp4 *const b = random_matrix(&right, VECTORS - 2, lengths[l]);
        bool same = true;

        CHECK(nvfp4_parts_valid(a) && nvfp4_parts_valid(b));
        for (size_t a_rows = 1; a_rows <= NVFP4_TILE; a_rows++) {
            for (size_t b_rows = 1; b_rows <= NVFP4_TILE; b_rows++) {
                const size_t a_row = (5 * a_rows + b_rows) % (a->rows - a_rows + 1);
                const size_t b_row = (a_rows + 3 * b_rows) % (b->rows - b_rows + 1);
                int64_t expected[NVFP4_TILE * NVFP4_TILE];
                int64_t sums[NVFP4_TILE * NVFP4_TILE];

                keccak_squeeze(&stream, (uint8_t *)expected, sizeof expected);
                for (size_t i = 0; i < COUNT(expected); i++) {
                    // Small enough to add any sum of these lengths to.
                    expected[i] >>= 2;
                }
                memcpy(sums, expected, sizeof sums);
                nvfp4_tile_portable(expected, a, a_row, a_rows, b, b_row, b_rows);
                nvfp4_tile_avx2(sums, a, a_row, a_rows, b, b_row, b_rows);
                same &= memcmp(sums, expected, sizeof sums) == 0;
            }
        }
        CHECK(same);
    }
}

#endif

// A matrix on a card.

enum : size_t {
    // A matrix whose last vectors do not fill their records, and which has
    // more records than pass through the stack at a time: its last ones
    // are put together where full ones were before.
    CARD_ROWS = 70,
    CARD_LENGTH = 448,
    CARD_GROUPS = CARD_LENGTH / NVFP4_GROUP,
    CARD_SETS = 3,
    CARD_BYTES = CARD_SETS * CARD_GROUPS * 1152,
    CARD_GUARD = 64,
};

enum : uint8_t { CARD_UNWRITTEN = 0x5c };

static_assert(CARD_SETS * CARD_GROUPS > NVFP4_CARD_RECORDS &&
              CARD_SETS * CARD_GROUPS % NVFP4_CARD_RECORDS < CARD_GROUPS);

// The bytes of a matrix on a card are its records, laid out here by their
// description alone: a record for each group of each 32 vectors, the
// groups of the same vectors after each other; in it 32 bytes of elements
// for each vector, their eight words in the order of a record, and then
// four scales for each; zeros where the matrix has no vector. Nothing is
// written behind the last record.
static void test_card_records(struct card *card)
{
    static const uint8_t elements_seed[] = "nvfp4_parts elements on a card";
    static const uint8_t scales_seed[] = "nvfp4_parts scales on a card";
    static const size_t order[] = {0, 4, 1, 5, 2, 6, 3, 7};
    static uint8_t elements[CARD_ROWS * CARD_LENGTH / 2];
    static uint8_t scales[CARD_ROWS * CARD_LENGTH / NVFP4_BLOCK];
    static uint8_t expected[CARD_BYTES + CARD_GUARD];
    static uint8_t actual[CARD_BYTES + CARD_GUARD];
    const struct nvfp4 matrix = {elements, scales, CARD_ROWS, CARD_LENGTH, 7};
    struct nvfp4_card on = {0};

    shake256(elements, sizeof elements, elements_seed, sizeof elements_seed);
    shake256(scales, sizeof scales, scales_seed, sizeof scales_seed);
    for (size_t i = 0; i < sizeof scales; i++) {
        // Scales of two exponents next to each other.
        scales[i] = 0x40 | (scales[i] & 15);
    }
    CHECK(nvfp4_parts_valid(&matrix));
    CHECK(nvfp4_card_bytes(CARD_ROWS, CARD_LENGTH) == CARD_BYTES);

    memset(expected, 0, CARD_BYTES);
    memset(expected + CARD_BYTES, CARD_UNWRITTEN, CARD_GUARD);
    for (size_t row = 0; row < CARD_ROWS; row++) {
        for (size_t group = 0; group < CARD_GROUPS; group++) {
            uint8_t *const record = expected + (row / 32 * CARD_GROUPS + group) * 1152;
            const uint8_t *const words = elements + row * (CARD_LENGTH / 2) + 32 * group;

            for (size_t place = 0; place < 8; place++) {
                memcpy(record + 32 * (row % 32) + 4 * place, words + 4 * order[place], 4);
            }
            memcpy(record + 1024 + 4 * (row % 32),
                   scales + row * (CARD_LENGTH / NVFP4_BLOCK) + 4 * group, 4);
        }
    }

    memset(actual, CARD_UNWRITTEN, sizeof actual);
    if (!card_allocate(card, &on.memory, sizeof actual)) {
        CHECK(false);
        return;
    }
    CHECK(card_write(card, on.memory, actual, sizeof actual));
    CHECK(nvfp4_parts_card_put(card, &on, &matrix));
    CHECK(card_read(card, actual, on.memory, sizeof actual));
    CHECK(memcmp(actual, expected, sizeof actual) == 0);
    card_free(card, on.memory);
    CHECK(card->failure == 0);
}

// The integer of a float, as the program of the products takes it, in a
// program of its own: thread t reads float t and writes its integer.
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Woverlength-strings"

static const char integers_text[] =
    ".version 8.8\n"
    ".target sm_120a\n"
    ".address_size 64\n"
    ".visible .entry integers(.param .u64 p_floats, .param .u64 p_integers)\n"
    "{\n"
    NVFP4_CARD_REGISTERS
    "mov.u32 %t32, %tid.x;\n"
    "cvt.u64.u32 %t64, %t32;\n"
    "ld.param.u64 %at_a, [p_floats];\n"
    "shl.b64 %u64, %t64, 2;\n"
    "add.u64 %at_a, %at_a, %u64;\n"
    "ld.global.f32 %low, [%at_a];\n"
    NVFP4_CARD_INTEGER("%low")
    "ld.param.u64 %out, [p_integers];\n"
    "shl.b64 %u64, %t64, 3;\n"
    "add.u64 %out, %out, %u64;\n"
    "st.global.s64 [%out], %v;\n"
    "ret;\n"
    "}\n";

#pragma GCC diagnostic pop

static const struct card_program integers_program = {.ptx = integers_text};

// The floats that a thread may hold are the whole numbers of units of
// 2^-20 below 2^42. Of each power of two among them, in either sign: the
// power itself, the largest float below the next that is such a number,
// and one drawn between the two. And the two zeros: the instruction of the
// tensor cores returned no negative one on the cards that were measured,
// and no program is to depend on it.
static void test_card_integers(struct card *card)
{
    enum : size_t { POWERS = 62, FLOATS = 2 + 6 * POWERS };
    static const uint8_t seed[] = "nvfp4_parts integers on a card";
    uint8_t drawn[3 * POWERS];
    uint32_t floats[FLOATS] = {0, UINT32_C(1) << 31};
    int64_t expected[FLOATS] = {0, 0};
    int64_t integers[FLOATS];
    struct card_memory from = {0};
    struct card_memory to = {0};
    size_t count = 2;

    static_assert((size_t)FLOATS <= CARD_THREADS);
    shake256(drawn, sizeof drawn, seed, sizeof seed);
    for (size_t power = 0; power < POWERS; power++) {
        // The float is mantissa * 2^(power - 43) units, so the mantissas
        // of the lowest powers end in zeros.
        const uint32_t step = power < 23 ? UINT32_C(1) << (23 - power) : 1;
        const uint32_t between = (uint32_t)drawn[3 * power] << 16 |
                                 (uint32_t)drawn[3 * power + 1] << 8 | drawn[3 * power + 2];
        const uint32_t mantissas[3] = {
            UINT32_C(1) << 23,
            (UINT32_C(1) << 24) - step,
            (UINT32_C(1) << 23 | between) / step * step,
        };

        for (size_t i = 0; i < 3; i++) {
            const uint32_t field = (uint32_t)(power + 107);
            const int64_t magnitude = power < 23 ? mantissas[i] >> (23 - power)
                                                 : (int64_t)mantissas[i] << (power - 23);

            floats[count] = field << 23 | (mantissas[i] & 0x7fffff);
            expected[count++] = magnitude;
            floats[count] = UINT32_C(1) << 31 | field << 23 | (mantissas[i] & 0x7fffff);
            expected[count++] = -magnitude;
        }
    }
    assert(count == FLOATS);
    // The smallest of them is one unit, and the largest is 2^62 less 2^38.
    CHECK(floats[2] == 0x35800000 && expected[2] == 1);
    CHECK(floats[FLOATS - 4] == 0x547fffff &&
          expected[FLOATS - 4] == (INT64_C(1) << 62) - (INT64_C(1) << 38));

    memset(integers, CARD_UNWRITTEN, sizeof integers);
    if (!card_allocate(card, &from, sizeof floats) ||
        !card_allocate(card, &to, sizeof integers)) {
        CHECK(false);
        return;
    }
    CHECK(card_write(card, from, floats, sizeof floats));
    CHECK(card_write(card, to, integers, sizeof integers));
    CHECK(card_run(card, &integers_program, "integers", 1, FLOATS,
                   (uint64_t[]){from.address, to.address}, 2));
    CHECK(card_read(card, integers, to, sizeof integers));
    CHECK(memcmp(integers, expected, sizeof integers) == 0);
    card_free(card, to);
    card_free(card, from);
    CHECK(card->failure == 0);
}

void test_nvfp4_parts(void)
{
    // The code written for the processor is the code that runs on it.
#if defined(CPU_X86_64)
    static const uint8_t seed[] = "nvfp4_parts";
    const bool avx2 = (cpu_features() & CPU_AVX2) != 0;

    CHECK(nvfp4_select() == (avx2 ? &nvfp4_avx2 : &nvfp4_portable));
    // And the back end for AVX2 is the vector code in each of its parts: a
    // portable function in its place would return the same, more slowly.
    CHECK(nvfp4_avx2.scales_valid == nvfp4_scales_valid_avx2 &&
          nvfp4_avx2.quantize == nvfp4_quantize_avx2 && nvfp4_avx2.tile == nvfp4_tile_avx2);
    if (avx2) {
        shake256_init(&stream);
        keccak_absorb(&stream, seed, sizeof seed);
        test_scales_valid();
        test_tiles();
    }
#else
    CHECK(nvfp4_select() == &nvfp4_portable);
#endif
    // Whether a card that is to be there opens is for the tests of the
    // cards to say.
    const size_t cards = check_cards();

    for (size_t index = 0; index < cards; index++) {
        struct card card;

        if (card_open(&card, index)) {
            test_card_records(&card);
            if (card.kind == CARD_PTX) {
                test_card_integers(&card);
            }
            card_close(&card);
        }
    }
}
