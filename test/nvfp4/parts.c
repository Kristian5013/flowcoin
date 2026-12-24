// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

// Tests of the parts of nvfp4. Every back end returns the same bytes, so
// no test of what the functions return can tell which of them ran: here
// the choice itself is looked at. And the parts that are written twice,
// for every processor and for AVX2, are set against each other directly,
// with every number of groups and of vectors that the code for AVX2 takes
// a way of its own for. The bytes that a matrix has in the memory of a
// card are no one's but the module's, and are looked at here as well, and
// so are the integer that a thread of a card takes a float for, in the
// program in PTX, and the float that it makes of a sum, in the program in
// SPIR-V. Of the program in SPIR-V the words themselves are looked at,
// which takes no card, with what it refuses to be built as and the shape
// that a card gets.
//
// So this file is all the files of nvfp4 with tests after them. The names
// that they offer each other and the rest of the library are renamed here,
// to leave them to the core that the other tests call.
#define nvfp4_valid nvfp4_parts_valid
#define nvfp4_quantize nvfp4_parts_quantize
#define nvfp4_quantize_random nvfp4_parts_quantize_random
#define nvfp4_transposable nvfp4_parts_transposable
#define nvfp4_quantize_transposable nvfp4_parts_quantize_transposable
#define nvfp4_transpose nvfp4_parts_transpose
#define nvfp4_values nvfp4_parts_values
#define nvfp4_sums nvfp4_parts_sums
#define nvfp4_product nvfp4_parts_product
#define nvfp4_float nvfp4_parts_float
#define nvfp4_card_put nvfp4_parts_card_put
#define nvfp4_card_get nvfp4_parts_card_get
#define nvfp4_card_sums nvfp4_parts_card_sums
#define nvfp4_card_product nvfp4_parts_card_product
#define nvfp4_scales_valid_portable nvfp4_parts_scales_valid_portable
#define nvfp4_avx2 nvfp4_parts_avx2
#define nvfp4_card_ptx nvfp4_parts_card_ptx
#define nvfp4_card_ptx_block nvfp4_parts_card_ptx_block
#define nvfp4_card_spirv nvfp4_parts_card_spirv
#define nvfp4_card_spirv_block nvfp4_parts_card_spirv_block

#include "engine/cpu/nvfp4_avx2.c"
#include "engine/cuda/nvfp4.c"
#include "engine/nvfp4.c"
#include "engine/nvfp4_card.c"
#include "engine/vulkan/nvfp4.c"

#include "crypto/keccak.h"
#include "engine/vulkan/spirv.h"
#include "test/check.h"
#include "test/suites.h"

#include <stdlib.h>

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

#if defined(CPU_X86_64)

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

// The nonce under which the key stream of a vector is made: the number of
// the matrix and then that of the vector, the lowest byte of each first,
// and nothing behind them.
static void test_random_nonce(void)
{
    static const uint8_t expected[] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
    static const uint8_t last[] = {0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff};
    uint8_t nonce[CHACHAPOLY_NONCE_BYTES + 1];

    memset(nonce, 0x5c, sizeof nonce);
    nvfp4_random_nonce(nonce, UINT64_C(0x0807060504030201), 0x0c0b0a09);
    CHECK_BYTES(nonce, expected, sizeof expected);
    // The last vector that a matrix may have.
    nvfp4_random_nonce(nonce, 0, UINT32_MAX);
    CHECK_BYTES(nonce, last, sizeof last);
    CHECK(nonce[CHACHAPOLY_NONCE_BYTES] == 0x5c);
}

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

// The bits of a float.
static uint32_t bits_of(float value)
{
    uint32_t bits;

    memcpy(&bits, &value, sizeof bits);
    return bits;
}

// The float of a sum, as the program of the products in SPIR-V makes it,
// in a program of its own: thread t of block b reads the sum of that
// place in the run and writes the bits of its float.
static void floats_build(struct card_code *code, const char *entry, size_t threads)
{
    const uint32_t sums = card_code_parameter(code, 0);
    const uint32_t floats = card_code_parameter(code, 1);
    const uint32_t exponent = nvfp4_code_low(code, card_code_parameter(code, 2));
    const uint32_t thread = card_code_thread(code);
    const uint32_t place = nvfp4_code_add(
        code, nvfp4_code_times(code, card_code_block(code), (uint32_t)threads), thread);

    assert(strcmp(entry, "floats") == 0);
    card_code_store(
        code, CARD_WORD, floats, place,
        nvfp4_code_nearest(code, card_code_load(code, CARD_WIDE, sums, place), exponent));
}

static const struct card_program floats_program = {.build = floats_build};

// The sums are those on which the float turns. Of each number of bits
// that a sum has, in either sign: the power of two itself; a mantissa
// that is even and one that is odd, each with half of its last place
// below it, with one less than the half and with one more; the mantissa
// of ones with the half and with all that fits below it, which carry into
// the next power; and numbers drawn between. With them zero, and the two
// ends of 64 bits. All of it under the exponents at both ends of those
// that a product has, and under one between.
static void test_card_floats(struct card *card)
{
    enum : size_t { THREADS = 128, BLOCKS = 9, SUMS = THREADS * BLOCKS, DRAWN = 3 };
    static const uint8_t seed[] = "nvfp4_parts floats on a card";
    static const int exponents[] = {NVFP4_FLOAT_EXPONENT_MIN, -43, NVFP4_FLOAT_EXPONENT_MAX};
    static int64_t sums[SUMS];
    static uint32_t expected[SUMS];
    static uint32_t floats[SUMS + 1];
    uint8_t drawn[63 * DRAWN * 8];
    uint64_t magnitudes[SUMS / 2];
    struct card_memory from = {0};
    struct card_memory to = {0};
    size_t count = 0;

    shake256(drawn, sizeof drawn, seed, sizeof seed);
    for (size_t top = 0; top < 63; top++) {
        const uint64_t power = UINT64_C(1) << top;

        magnitudes[count++] = power;
        for (size_t i = 0; i < DRAWN; i++) {
            uint64_t below;

            memcpy(&below, drawn + 8 * (DRAWN * top + i), sizeof below);
            magnitudes[count++] = power | (below & (power - 1));
        }
        if (top < 24) {
            continue;
        }
        // The last place of the mantissa of a number of so many bits, and
        // the half of it.
        const uint64_t last = UINT64_C(1) << (top - 23);
        const uint64_t half = last / 2;
        const uint64_t even = power | (UINT64_C(0x2a5a5a) << (top - 23));
        const uint64_t odd = even | last;
        const uint64_t ones = (UINT64_C(0xffffff) << (top - 23));

        magnitudes[count++] = even + half;
        magnitudes[count++] = odd + half;
        magnitudes[count++] = ones + half;
        magnitudes[count++] = ones + (last - 1);
        if (half > 1) {
            magnitudes[count++] = even + half - 1;
            magnitudes[count++] = even + half + 1;
            magnitudes[count++] = odd + half - 1;
            magnitudes[count++] = odd + half + 1;
        }
    }
    assert(2 * count + 4 <= SUMS);
    memset(sums, 0, sizeof sums);
    for (size_t i = 0; i < count; i++) {
        sums[2 * i] = (int64_t)magnitudes[i];
        sums[2 * i + 1] = -(int64_t)magnitudes[i];
    }
    sums[2 * count] = INT64_MAX;
    sums[2 * count + 1] = INT64_MIN;
    sums[2 * count + 2] = INT64_MIN + 1;
    // The half of a last place goes to the even mantissa: down from an
    // even one, and up from an odd one.
    CHECK(magnitudes[4 * 24 + 4] == (UINT64_C(0xaa5a5a) << 1) + 1 &&
          magnitudes[4 * 24 + 5] == (UINT64_C(0xaa5a5b) << 1) + 1);
    CHECK(bits_of(nvfp4_parts_float((INT64_C(0xaa5a5a) << 1) + 1, 0)) == 0x4baa5a5a &&
          bits_of(nvfp4_parts_float((INT64_C(0xaa5a5b) << 1) + 1, 0)) == 0x4baa5a5c);

    if (!card_allocate(card, &from, sizeof sums) || !card_allocate(card, &to, sizeof floats)) {
        CHECK(false);
        return;
    }
    CHECK(card_write(card, from, sums, sizeof sums));
    for (size_t e = 0; e < COUNT(exponents); e++) {
        // The exponent field as nvfp4_code_nearest() takes it.
        const uint64_t parameters[3] = {from.address, to.address,
                                        (uint64_t)(exponents[e] + 127 + 63 - 1)};

        for (size_t i = 0; i < SUMS; i++) {
            expected[i] = bits_of(nvfp4_parts_float(sums[i], exponents[e]));
        }
        memset(floats, CARD_UNWRITTEN, sizeof floats);
        CHECK(card_write(card, to, floats, sizeof floats));
        CHECK(card_run(card, &floats_program, "floats", BLOCKS, THREADS, parameters, 3));
        CHECK(card_read(card, floats, to, sizeof floats));
        CHECK(memcmp(floats, expected, sizeof expected) == 0);
        CHECK(all_bytes((const uint8_t *)&floats[SUMS], sizeof floats[SUMS], CARD_UNWRITTEN));
    }
    card_free(card, to);
    card_free(card, from);
    CHECK(card->failure == 0);
}

// The entries of the program in SPIR-V are the same words on every machine,
// whatever compiled this file: so many of them, and this the SHAKE256 of
// the module as a file, its words in little-endian order.
//
// They are the modules that the validator of SPIRV-Tools accepted under the
// rules of Vulkan 1.3, and that the cards were measured with. No test on a
// card stands in for that. Of the modules that mechanical changes to the
// code make, the three drivers that were tried took 26 that the validator
// refuses, each with a value of the wrong type for its operation, and
// computed every sum of the tests with them; and one that reads beyond
// the words that its block shares found zeros there under two of the
// drivers. So an entry that differs from these is another program: it is
// validated and measured again before its digest is written here.
static void test_card_entries(void)
{
    static const struct {
        const char *entry;
        size_t threads;
        size_t count;
        const char *digest;
    } entries[] = {
        {"nvfp4_sums", 128, 17884,
         "d6f2da0abf8fd20464875207fb283d5c8d4257ecafcb723d6120acfdd1214926"},
        {"nvfp4_product", 128, 22906,
         "e89c783b39f9e314d3aa7a088a7c10d8d9f30f4bd702d1919a6a578796d2388a"},
        {"nvfp4_sums", 256, 10332,
         "6d52cbf5e23c88a422ec2520ae51c87375732351af1343380595b1b8daa300a0"},
        {"nvfp4_product", 256, 12862,
         "36d3472b62a25e618889a1b62bc5300ff15507b61991e9a0aac0153d351c02b4"},
    };
    static uint32_t words[CARD_SPIRV_WORDS];
    static uint8_t bytes[4 * CARD_SPIRV_WORDS];

    for (size_t e = 0; e < COUNT(entries); e++) {
        uint8_t expected[32];
        uint8_t digest[32];
        const size_t count = card_spirv(
            words, card_code_take(&nvfp4_card_program, entries[e].entry, entries[e].threads));

        card_code_give();
        CHECK(unhex(expected, sizeof expected, entries[e].digest) == sizeof expected);
        CHECK(count == entries[e].count);
        for (size_t i = 0; i < count; i++) {
            bytes[4 * i] = (uint8_t)words[i];
            bytes[4 * i + 1] = (uint8_t)(words[i] >> 8);
            bytes[4 * i + 2] = (uint8_t)(words[i] >> 16);
            bytes[4 * i + 3] = (uint8_t)(words[i] >> 24);
        }
        shake256(digest, sizeof digest, bytes, 4 * count);
        CHECK_BYTES(digest, expected, sizeof digest);
    }
}

// An entry that is asked of a program, and a program that builds the sums
// in the shape that `shaped` holds.
struct asked {
    const struct card_program *program;
    const char *entry;
    size_t threads;
};

static struct nvfp4_code_shape shaped;

static void shaped_build(struct card_code *code, const char *entry, size_t threads)
{
    (void)entry;
    (void)threads;
    nvfp4_code_entry(code, shaped, false);
}

static const struct card_program shaped_program = {.build = shaped_build};

static void run_asked(void *argument)
{
    const struct asked *const asked = argument;

    if (card_code_take(asked->program, asked->entry, asked->threads) == nullptr) {
        abort();
    }
    card_code_give();
}

// What the program is not built as. It has the two entries, each for
// blocks of the threads of one of its two shapes, and no other. And the
// shape of a block gives no thread a tile of more than eight vectors of a
// matrix, of which the arrays of the code have room for no more; it has
// each thread take apart the same number of words of codes, which are all
// those of a vector or half of them.
static void test_card_refused(void)
{
    static const struct {
        const char *entry;
        size_t threads;
        bool refused;
    } entries[] = {
        {"nvfp4_sums", 128, false},   {"nvfp4_sums", 256, false},
        {"nvfp4_product", 128, false}, {"nvfp4_product", 256, false},
        {"other", 128, true},          {"other", 256, true},
        {"nvfp4_sums", 64, true},      {"nvfp4_sums", 255, true},
        {"nvfp4_sums", 257, true},     {"nvfp4_product", 1, true},
        {"nvfp4_product", 127, true},  {"nvfp4_product", CARD_THREADS, true},
    };
    static const struct {
        struct nvfp4_code_shape shape;
        bool refused;
    } shapes[] = {
        // The two shapes of the program, and one with a tile of eight
        // vectors of the first matrix.
        {{16, 8, 4, 8}, false},
        {{16, 16, 4, 4}, false},
        {{8, 16, 8, 4}, false},
        // A tile of nine vectors, of either matrix, and nothing else
        // amiss: each thread has a whole vector to take apart.
        {{2, 18, 9, 1}, true},
        {{18, 2, 1, 9}, true},
        // 132 vectors for 128 threads.
        {{32, 4, 4, 1}, true},
        // A quarter of a vector for each thread, and three quarters.
        {{16, 16, 2, 2}, true},
        {{16, 8, 4, 4}, true},
    };

    for (size_t e = 0; e < COUNT(entries); e++) {
        struct asked asked = {&nvfp4_card_program, entries[e].entry, entries[e].threads};

        CHECK(check_aborts(run_asked, &asked) == entries[e].refused);
    }
    for (size_t s = 0; s < COUNT(shapes); s++) {
        struct asked asked = {&shaped_program, "shaped",
                              shapes[s].shape.along_a * shapes[s].shape.along_b};

        shaped = shapes[s].shape;
        CHECK(check_aborts(run_asked, &asked) == shapes[s].refused);
    }
}

// The shape that a card gets is the one of 128 threads on a card of NVIDIA,
// whatever its blocks have room for, and on a card whose blocks have room
// for fewer than 256 threads; and the one of 256 threads on every other.
// The two are as their description says, and so are the blocks of the
// program in PTX.
static void test_card_shape(void)
{
    static const struct {
        uint32_t maker;
        size_t threads;
        size_t shape;
    } cases[] = {
        {CARD_NVIDIA, CARD_THREADS, 0}, {CARD_NVIDIA, 256, 0}, {CARD_NVIDIA, 128, 0},
        {0x8086, CARD_THREADS, 1},      {0x8086, 257, 1},      {0x8086, 256, 1},
        {0x8086, 255, 0},               {0x8086, 128, 0},      {0x1002, CARD_THREADS, 1},
        {0x1002, 128, 0},               {0, 256, 1},           {0, 128, 0},
    };
    static struct card card = {.kind = CARD_SPIRV};
    const struct nvfp4_code_shape *const larger = &nvfp4_code_shapes[0];
    const struct nvfp4_code_shape *const smaller = &nvfp4_code_shapes[1];

    CHECK(COUNT(nvfp4_code_shapes) == 2);
    CHECK(larger->along_a == 16 && larger->along_b == 8 && larger->tile_a == 4 &&
          larger->tile_b == 8);
    CHECK(smaller->along_a == 16 && smaller->along_b == 16 && smaller->tile_a == 4 &&
          smaller->tile_b == 4);
    for (size_t c = 0; c < COUNT(cases); c++) {
        card.maker = cases[c].maker;
        card.threads = cases[c].threads;
        CHECK(nvfp4_code_shape(&card) == &nvfp4_code_shapes[cases[c].shape]);
        const struct nvfp4_card_block block = nvfp4_card_spirv_block(&card);

        CHECK(block.vectors_a == 64 && block.vectors_b == 64 &&
              block.threads == (cases[c].shape == 0 ? 128 : 256));
    }
    CHECK(nvfp4_card_ptx_block.vectors_a == 64 && nvfp4_card_ptx_block.vectors_b == 32 &&
          nvfp4_card_ptx_block.threads == 128);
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
          nvfp4_avx2.quantize == nvfp4_quantize_avx2 &&
          nvfp4_avx2.quantize_transposable == nvfp4_quantize_transposable_avx2 &&
          nvfp4_avx2.tile == nvfp4_tile_avx2);
    if (avx2) {
        shake256_init(&stream);
        keccak_absorb(&stream, seed, sizeof seed);
        test_scales_valid();
        test_tiles();
    }
#else
    CHECK(nvfp4_select() == &nvfp4_portable);
#endif
    test_random_nonce();
    // The program in SPIR-V is looked at where there is no card as well.
    test_card_entries();
    test_card_refused();
    test_card_shape();
    // Whether a card that is to be there opens is for the tests of the
    // cards to say.
    const size_t cards = check_cards();

    for (size_t index = 0; index < cards; index++) {
        struct card card;

        if (card_open(&card, index)) {
            test_card_records(&card);
            if (card.kind == CARD_PTX) {
                test_card_integers(&card);
            } else {
                test_card_floats(&card);
            }
            card_close(&card);
        }
    }
}
