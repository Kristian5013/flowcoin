// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

// Tests of the parts of nvfp4.c. Every back end returns the same bytes, so
// no test of what the functions return can tell which of them ran: here
// the choice itself is looked at. And the parts that are written twice,
// for every processor and for AVX2, are set against each other directly,
// with every number of groups and of vectors that the code for AVX2 takes
// a way of its own for.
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
}
