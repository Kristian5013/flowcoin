// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "engine/nvfp4.h"

#include "base/cpu.h"
#include "engine/vulkan/spirv.h"

#include <assert.h>
#include <stdbit.h>
#include <string.h>

#if defined(CPU_X86_64)
#include <immintrin.h>
#endif

// Every implementation of the module is in this file: the portable code,
// which is the definition of every result, then the same functions for
// AVX2, and at the end the product on a graphics card, with the program
// that the card runs. On the processor all of it is integer arithmetic: a
// float is taken apart into its bits and put together from them, and no
// operation on floats is left to the processor, whose rounding mode and
// whose treatment of tiny numbers a caller may have changed. The public
// functions for the processor pick a back end by the processor features
// in use.

// Twice the value of an element, by its code.
static const int8_t nvfp4_halves[16] = {0, 1, 2, 3, 4, 6, 8, 12, 0, -1, -2, -3, -4, -6, -8, -12};

// A scale is mantissa * 2^(exponent - 10): with the exponent e of its byte
// and the mantissa m, (8 + m) * 2^(e - 10), and m * 2^(1 - 10) for an e of
// zero. A value is therefore half * mantissa * 2^(exponent - 11) times the
// power of two of its matrix, `half` being twice its element.
static inline int nvfp4_scale_mantissa(uint8_t scale)
{
    return scale >> 3 != 0 ? 8 + (scale & 7) : scale & 7;
}

static inline int nvfp4_scale_exponent(uint8_t scale)
{
    return scale >> 3 != 0 ? scale >> 3 : 1;
}

enum : int {
    // The exponent of the unit that the sums of a product count in, less
    // the exponents of the two matrices: twice the -11 above, and the two
    // exponents of the scales start at one each.
    NVFP4_SUM_EXPONENT = -20,
    // The exponents that nvfp4_float() takes: those of a sum, and the
    // exponent of a value lies within them.
    NVFP4_FLOAT_EXPONENT_MIN = 2 * NVFP4_EXPONENT_MIN + NVFP4_SUM_EXPONENT,
    NVFP4_FLOAT_EXPONENT_MAX = 2 * NVFP4_EXPONENT_MAX + NVFP4_SUM_EXPONENT,
};

// The products of a block add up to 16 * 12 * 12 * 15 * 15 at most, in
// units that the two scales shift by up to 28 bits, so the sums of the
// longest vectors stay below 2^62.
static_assert(NVFP4_LENGTH_MAX / NVFP4_BLOCK * (16 * 144 * 225) < INT64_C(1) << (62 - 28));

// Whether the scales of a group are scales, and lie as close together as
// those of a group do.
static bool nvfp4_group_valid(const uint8_t scales[static NVFP4_GROUP / NVFP4_BLOCK])
{
    int lowest = 15;
    int highest = 1;

    for (size_t block = 0; block < NVFP4_GROUP / NVFP4_BLOCK; block++) {
        const uint8_t scale = scales[block];

        if (scale > NVFP4_SCALE_MAX) {
            return false;
        }
        if (scale != 0) {
            const int exponent = nvfp4_scale_exponent(scale);

            lowest = exponent < lowest ? exponent : lowest;
            highest = exponent > highest ? exponent : highest;
        }
    }
    return highest <= lowest + 1;
}

static bool nvfp4_scales_valid_portable(const uint8_t *scales, size_t groups)
{
    for (size_t group = 0; group < groups; group++) {
        if (!nvfp4_group_valid(scales + group * (NVFP4_GROUP / NVFP4_BLOCK))) {
            return false;
        }
    }
    return true;
}

// The parts of the quantizer that every back end shares are made part of
// each: a function that is compiled for one set of instructions does not
// otherwise take in one compiled for another, and a call from the middle
// of vector code costs the registers that it has in use.

// The bits of a float without its sign: its magnitude. They order as the
// magnitudes do, as integers, with an infinity and a NaN beyond every
// number. So the quantizer compares a magnitude with a number by the bits
// of the float that the number is, and an exponent is added to a number by
// adding it to the exponent field of those bits, eight bits from bit 23 on.
static inline uint32_t nvfp4_magnitude(float value)
{
    uint32_t bits;

    memcpy(&bits, &value, sizeof bits);
    return bits & 0x7fffffff;
}

static inline bool nvfp4_negative(float value)
{
    uint32_t bits;

    memcpy(&bits, &value, sizeof bits);
    return bits >> 31 != 0;
}

// The exponent of a matrix whose largest magnitude is given: the smallest
// at which the largest value of the format reaches it.
[[gnu::always_inline]] static inline int nvfp4_exponent(uint32_t largest)
{
    // The largest value is 6 * 448 * 2^exponent, and 6 * 448 is 1.3125 *
    // 2^11: a float with the exponent field 127 + 11 and the fraction bits
    // 0x280000. It reaches a magnitude of the same exponent whose fraction
    // is not above that; for any other the exponent goes up by one.
    const int field = (int)(largest >> 23);
    const int exponent = field - 138 + ((largest & 0x7fffff) > 0x280000 ? 1 : 0);

    if (exponent < NVFP4_EXPONENT_MIN) {
        return NVFP4_EXPONENT_MIN;
    }
    return exponent > NVFP4_EXPONENT_MAX ? NVFP4_EXPONENT_MAX : exponent;
}

// The scale of a block whose largest magnitude is given, in a matrix of
// the given exponent: the one nearest to a sixth of the magnitude.
//
// The scales with one exponent are the numbers 8 to 15 times a power of
// two, and those with the next exponent go on from 16 times that power. So
// a sixth of the magnitude is divided by the power of two of the scales
// around it and rounded to a whole number, to the even one from halfway
// between two. The byte of a scale goes up by one as that number does, to
// the next exponent as well, so the even number gives the even byte. The
// scales with the two lowest exponents are the numbers 0 to 15 times one
// power of two.
[[gnu::always_inline]] static inline uint8_t nvfp4_scale(uint32_t largest, int exponent)
{
    const int field = (int)(largest >> 23);
    const uint32_t mantissa = (largest & 0x7fffff) | 0x800000;
    // The magnitude is mantissa * 2^(field - 150), and a third of it is at
    // least 2^power and less than twice that. A magnitude too small to be
    // a normal float comes out as a larger one here that is still too
    // small for any scale but zero.
    const int power = field - 128 - (mantissa < 0xc00000 ? 1 : 0);
    // The exponent of the scales from which a sixth of the magnitude is at
    // least the first, 8 * 2^(scale_exponent - 10 + exponent). The lowest
    // exponent stands for all below it. One above the highest is left as
    // it is: it makes a byte beyond the largest scale.
    int scale_exponent = power + 6 - exponent;

    scale_exponent = scale_exponent < 1 ? 1 : scale_exponent;
    // A sixth of the magnitude over that power of two is mantissa / (3 *
    // 2^shift), and the shift is 18 or 19 unless the scale exponent was
    // raised to the lowest. Then the shift is larger: from 24 on the
    // quotient is below a half, and the scale is zero.
    const int shift = scale_exponent + exponent - field + 141;

    if (shift > 23) {
        return 0;
    }
    const uint32_t whole = mantissa >> shift;
    const uint32_t floor = whole / 3;
    const uint32_t rest = (whole - 3 * floor) << shift |
                          (mantissa & ((UINT32_C(1) << shift) - 1));
    const uint32_t half = UINT32_C(3) << (shift - 1);
    // Up from more than half of the divisor, and from half of it to an
    // even number: written without a jump, which a processor could not
    // foresee.
    const uint32_t number = floor + (rest + floor % 2 > half ? 1 : 0);
    const uint32_t byte = (uint32_t)(scale_exponent - 1) * 8 + number;

    // A magnitude beyond the largest scale gets the largest.
    return byte > NVFP4_SCALE_MAX ? NVFP4_SCALE_MAX : (uint8_t)byte;
}

// Brings the scales of a group together: a scale more than an exponent
// below the largest of the group becomes the smallest with the exponent
// below it, the mantissa bits zero.
[[gnu::always_inline]] static inline void nvfp4_gather(
    uint8_t scales[static NVFP4_GROUP / NVFP4_BLOCK])
{
    int highest = 1;

    // The highest exponent of the group. A scale of zero comes with the
    // lowest, which is above none.
    for (size_t block = 0; block < NVFP4_GROUP / NVFP4_BLOCK; block++) {
        const int exponent = nvfp4_scale_exponent(scales[block]);

        highest = exponent > highest ? exponent : highest;
    }
    for (size_t block = 0; block < NVFP4_GROUP / NVFP4_BLOCK; block++) {
        if (scales[block] != 0 && nvfp4_scale_exponent(scales[block]) < highest - 1) {
            scales[block] = (uint8_t)((highest - 1) << 3);
        }
    }
}

enum : size_t { NVFP4_MIDDLES = 7 };

// The middles between the eight magnitudes of an element, in quarters of
// the scale, are 1, 3, 5, 7, 10, 14 and 20. A row holds them times one
// mantissa of a scale, from 1 to 15, as the bits of floats. A magnitude on
// a middle goes to the even code of the two, which is the upper one at
// every second middle: there the row holds one less, so that the code of a
// magnitude is the number of entries that it is above.
static const uint32_t nvfp4_middles[15][NVFP4_MIDDLES] = {
    {0x3f800000, 0x403fffff, 0x40a00000, 0x40dfffff, 0x41200000, 0x415fffff, 0x41a00000},
    {0x40000000, 0x40bfffff, 0x41200000, 0x415fffff, 0x41a00000, 0x41dfffff, 0x42200000},
    {0x40400000, 0x410fffff, 0x41700000, 0x41a7ffff, 0x41f00000, 0x4227ffff, 0x42700000},
    {0x40800000, 0x413fffff, 0x41a00000, 0x41dfffff, 0x42200000, 0x425fffff, 0x42a00000},
    {0x40a00000, 0x416fffff, 0x41c80000, 0x420bffff, 0x42480000, 0x428bffff, 0x42c80000},
    {0x40c00000, 0x418fffff, 0x41f00000, 0x4227ffff, 0x42700000, 0x42a7ffff, 0x42f00000},
    {0x40e00000, 0x41a7ffff, 0x420c0000, 0x4243ffff, 0x428c0000, 0x42c3ffff, 0x430c0000},
    {0x41000000, 0x41bfffff, 0x42200000, 0x425fffff, 0x42a00000, 0x42dfffff, 0x43200000},
    {0x41100000, 0x41d7ffff, 0x42340000, 0x427bffff, 0x42b40000, 0x42fbffff, 0x43340000},
    {0x41200000, 0x41efffff, 0x42480000, 0x428bffff, 0x42c80000, 0x430bffff, 0x43480000},
    {0x41300000, 0x4203ffff, 0x425c0000, 0x4299ffff, 0x42dc0000, 0x4319ffff, 0x435c0000},
    {0x41400000, 0x420fffff, 0x42700000, 0x42a7ffff, 0x42f00000, 0x4327ffff, 0x43700000},
    {0x41500000, 0x421bffff, 0x42820000, 0x42b5ffff, 0x43020000, 0x4335ffff, 0x43820000},
    {0x41600000, 0x4227ffff, 0x428c0000, 0x42c3ffff, 0x430c0000, 0x4343ffff, 0x438c0000},
    {0x41700000, 0x4233ffff, 0x42960000, 0x42d1ffff, 0x43160000, 0x4351ffff, 0x43960000},
};

// The limits between the codes of the elements of a block: the code of a
// magnitude is the number of limits that it is above. A limit is an entry
// of a row of the table with `power` added to it.
struct nvfp4_limits {
    const uint32_t *middles;
    uint32_t power;
};

// The limits under a scale that is not zero, in a matrix of the given
// exponent.
[[gnu::always_inline]] static inline struct nvfp4_limits nvfp4_limits(uint8_t scale, int exponent)
{
    return (struct nvfp4_limits){
        .middles = nvfp4_middles[nvfp4_scale_mantissa(scale) - 1],
        // A quarter of the scale is its mantissa times a power of two,
        // whose exponent goes to the exponent field.
        .power = (uint32_t)(nvfp4_scale_exponent(scale) - 12 + exponent) << 23,
    };
}

// The code of the element nearest to a float.
static inline uint8_t nvfp4_element(float value, struct nvfp4_limits limits)
{
    const uint32_t magnitude = nvfp4_magnitude(value);
    unsigned code = 0;

    for (size_t i = 0; i < NVFP4_MIDDLES; i++) {
        code += magnitude > limits.middles[i] + limits.power;
    }
    return (uint8_t)(code != 0 && nvfp4_negative(value) ? code | 8 : code);
}

static void nvfp4_quantize_portable(struct nvfp4 *matrix, const float *values)
{
    const size_t count = matrix->rows * matrix->length;
    uint32_t largest = 0;

    for (size_t i = 0; i < count; i++) {
        const uint32_t magnitude = nvfp4_magnitude(values[i]);

        largest = magnitude > largest ? magnitude : largest;
    }
    matrix->exponent = nvfp4_exponent(largest);

    for (size_t group = 0; group < count; group += NVFP4_GROUP) {
        uint8_t *const scales = matrix->scales + group / NVFP4_BLOCK;

        // The scale that suits each block, and then the scales that the
        // group can have.
        for (size_t block = 0; block < NVFP4_GROUP / NVFP4_BLOCK; block++) {
            const float *const floats = values + group + NVFP4_BLOCK * block;
            uint32_t largest_here = 0;

            for (size_t i = 0; i < NVFP4_BLOCK; i++) {
                const uint32_t magnitude = nvfp4_magnitude(floats[i]);

                largest_here = magnitude > largest_here ? magnitude : largest_here;
            }
            scales[block] = nvfp4_scale(largest_here, matrix->exponent);
        }
        nvfp4_gather(scales);

        for (size_t block = 0; block < NVFP4_GROUP / NVFP4_BLOCK; block++) {
            const float *const floats = values + group + NVFP4_BLOCK * block;
            uint8_t *const elements = matrix->elements + (group + NVFP4_BLOCK * block) / 2;

            // Under the scale zero every element is zero.
            if (scales[block] == 0) {
                memset(elements, 0, NVFP4_BLOCK / 2);
                continue;
            }
            const struct nvfp4_limits limits = nvfp4_limits(scales[block], matrix->exponent);

            for (size_t i = 0; i < NVFP4_BLOCK; i += 2) {
                const uint8_t first = nvfp4_element(floats[i], limits);
                const uint8_t second = nvfp4_element(floats[i + 1], limits);

                elements[i / 2] = (uint8_t)(first | second << 4);
            }
        }
    }
}

// The float nearest to sum * 2^exponent, for an exponent that nvfp4_float()
// takes. It is made part of the loops that write floats.
[[gnu::always_inline]] static inline float nvfp4_nearest(int64_t sum, int exponent)
{
    // The sign and the magnitude, without a jump on the sign, which a
    // processor cannot foresee: all ones are subtracted from the bits
    // turned over, which negates.
    const uint64_t sign = (uint64_t)sum >> 63;
    const uint64_t magnitude = ((uint64_t)sum ^ (0 - sign)) + sign;
    uint32_t bits = 0;
    float value;

    if (magnitude != 0) {
        // The place of the highest bit: the float is 2^top times a mantissa
        // of 24 bits that starts with it. With that bit moved to the top of
        // the 64, the mantissa is the upper 24 bits and the 40 below them
        // are what is dropped.
        const int top = (int)stdc_bit_width(magnitude) - 1;
        const uint64_t aligned = magnitude << (63 - top);
        const uint32_t mantissa = (uint32_t)(aligned >> 40);
        const uint64_t dropped = aligned & ((UINT64_C(1) << 40) - 1);
        // The mantissa goes up by one if the dropped bits are more than
        // half of its last place, or half of it with the mantissa odd.
        const uint32_t up = dropped + mantissa % 2 > UINT64_C(1) << 39 ? 1 : 0;

        // The highest bit of the mantissa is not stored. The rest is added
        // to the exponent field, not set under it: a mantissa of all ones
        // that goes up is 2^24, and the carry makes of it what it is, 2^23
        // with the next exponent.
        bits = (uint32_t)sign << 31 |
               (((uint32_t)(top + exponent + 127) << 23) + (mantissa - (UINT32_C(1) << 23) + up));
    }
    memcpy(&value, &bits, sizeof value);
    return value;
}

float nvfp4_float(int64_t sum, int exponent)
{
    assert(exponent >= NVFP4_FLOAT_EXPONENT_MIN && exponent <= NVFP4_FLOAT_EXPONENT_MAX);
    return nvfp4_nearest(sum, exponent);
}

enum : size_t {
    // The vectors of each matrix that are multiplied with each other at a
    // time: the sums of a tile are complete before the next is begun, so a
    // product needs no memory but the stack.
    NVFP4_TILE = 16,
    // The elements of those vectors that the portable code unpacks at a
    // time.
    NVFP4_PIECE = 512,
};

// A piece of the vectors of a tile, unpacked: twice each element, and the
// two parts of the scale of each block.
struct nvfp4_piece {
    int8_t halves[NVFP4_TILE][NVFP4_PIECE];
    uint8_t mantissas[NVFP4_TILE][NVFP4_PIECE / NVFP4_BLOCK];
    uint8_t exponents[NVFP4_TILE][NVFP4_PIECE / NVFP4_BLOCK];
};

static void nvfp4_unpack(struct nvfp4_piece *piece, const struct nvfp4 *matrix, size_t row,
                         size_t rows, size_t at, size_t len)
{
    for (size_t r = 0; r < rows; r++) {
        const uint8_t *const elements =
            matrix->elements + nvfp4_elements_bytes(row + r, matrix->length) + at / 2;
        const uint8_t *const scales =
            matrix->scales + nvfp4_scales_bytes(row + r, matrix->length) + at / NVFP4_BLOCK;

        for (size_t i = 0; i < len / 2; i++) {
            piece->halves[r][2 * i] = nvfp4_halves[elements[i] & 15];
            piece->halves[r][2 * i + 1] = nvfp4_halves[elements[i] >> 4];
        }
        for (size_t block = 0; block < len / NVFP4_BLOCK; block++) {
            piece->mantissas[r][block] = (uint8_t)nvfp4_scale_mantissa(scales[block]);
            piece->exponents[r][block] = (uint8_t)nvfp4_scale_exponent(scales[block]);
        }
    }
}

// Adds to the sums of a tile what the vectors from a_row and from b_row on
// contribute: sums[NVFP4_TILE * i + j] is that of vector a_row + i with
// vector b_row + j.
static void nvfp4_tile_portable(int64_t sums[static NVFP4_TILE * NVFP4_TILE],
                                const struct nvfp4 *a, size_t a_row, size_t a_rows,
                                const struct nvfp4 *b, size_t b_row, size_t b_rows)
{
    struct nvfp4_piece left;
    struct nvfp4_piece right;

    for (size_t at = 0; at < a->length; at += NVFP4_PIECE) {
        const size_t len = a->length - at < NVFP4_PIECE ? a->length - at : NVFP4_PIECE;

        nvfp4_unpack(&left, a, a_row, a_rows, at, len);
        nvfp4_unpack(&right, b, b_row, b_rows, at, len);
        for (size_t i = 0; i < a_rows; i++) {
            for (size_t j = 0; j < b_rows; j++) {
                int64_t sum = 0;

                for (size_t block = 0; block < len / NVFP4_BLOCK; block++) {
                    const int8_t *const x = left.halves[i] + NVFP4_BLOCK * block;
                    const int8_t *const y = right.halves[j] + NVFP4_BLOCK * block;
                    int32_t dot = 0;

                    for (size_t k = 0; k < NVFP4_BLOCK; k++) {
                        dot += x[k] * y[k];
                    }
                    // The scales: the two mantissas, and a power of two
                    // that is at least 2^0. A multiplication, since the
                    // language leaves the shift of a negative number
                    // undefined.
                    dot *= left.mantissas[i][block] * right.mantissas[j][block];
                    sum += dot * (INT64_C(1) << (left.exponents[i][block] +
                                                 right.exponents[j][block] - 2));
                }
                sums[NVFP4_TILE * i + j] += sum;
            }
        }
    }
}

#if defined(CPU_X86_64)

#define NVFP4_AVX2 [[gnu::target("avx2")]] static
#define NVFP4_AVX2_INLINE [[gnu::always_inline, gnu::target("avx2")]] static inline

NVFP4_AVX2 bool nvfp4_scales_valid_avx2(const uint8_t *scales, size_t groups)
{
    // The scales of eight groups at a time: every group in four bytes of a
    // register, and what is found about it in the lowest of them.
    enum : size_t { GROUPS = 8 };
    const __m256i ones = _mm256_set1_epi8(1);
    __m256i wrong = _mm256_setzero_si256();
    size_t group = 0;

    for (; group + GROUPS <= groups; group += GROUPS) {
        const __m256i bytes = _mm256_loadu_si256(
            (const __m256i *)(scales + group * (NVFP4_GROUP / NVFP4_BLOCK)));
        const __m256i none = _mm256_cmpeq_epi8(bytes, _mm256_setzero_si256());
        // The exponents, the lowest of them counting as one.
        const __m256i exponents = _mm256_max_epu8(
            _mm256_and_si256(_mm256_srli_epi16(bytes, 3), _mm256_set1_epi8(15)), ones);
        // The lowest and the highest of a group, among its scales that are
        // not zero. A group without any has the lowest 255 and the highest
        // zero.
        __m256i lowest = _mm256_or_si256(exponents, none);
        __m256i highest = _mm256_andnot_si256(none, exponents);

        lowest = _mm256_min_epu8(lowest, _mm256_srli_epi16(lowest, 8));
        lowest = _mm256_min_epu8(lowest, _mm256_srli_epi32(lowest, 16));
        highest = _mm256_max_epu8(highest, _mm256_srli_epi16(highest, 8));
        highest = _mm256_max_epu8(highest, _mm256_srli_epi32(highest, 16));
        // Wrong is a highest above the lowest plus one, and a byte above
        // the largest scale: the difference to it is zero for any other
        // byte.
        const __m256i apart = _mm256_cmpgt_epi8(highest, _mm256_add_epi8(lowest, ones));

        wrong = _mm256_or_si256(wrong, _mm256_and_si256(apart, _mm256_set1_epi32(255)));
        wrong = _mm256_or_si256(wrong,
                                _mm256_subs_epu8(bytes, _mm256_set1_epi8(NVFP4_SCALE_MAX)));
    }
    return _mm256_testz_si256(wrong, wrong) != 0 &&
           nvfp4_scales_valid_portable(scales + group * (NVFP4_GROUP / NVFP4_BLOCK),
                                       groups - group);
}

// Eight floats as their bits.
NVFP4_AVX2_INLINE __m256i nvfp4_load_avx2(const float *values)
{
    return _mm256_loadu_si256((const __m256i *)values);
}

// The largest of eight magnitudes.
NVFP4_AVX2_INLINE uint32_t nvfp4_largest_avx2(__m256i magnitudes)
{
    __m128i largest = _mm_max_epu32(_mm256_castsi256_si128(magnitudes),
                                    _mm256_extracti128_si256(magnitudes, 1));

    largest = _mm_max_epu32(largest, _mm_shuffle_epi32(largest, 0x4e));
    largest = _mm_max_epu32(largest, _mm_shuffle_epi32(largest, 0xb1));
    return (uint32_t)_mm_cvtsi128_si32(largest);
}

// The elements of a block whose scale is not zero: sixteen floats by their
// bits, eight in each register, become eight bytes.
NVFP4_AVX2_INLINE void nvfp4_block_avx2(uint8_t *elements, __m256i first, __m256i second,
                                        uint8_t scale, int exponent)
{
    const __m256i magnitude = _mm256_set1_epi32(0x7fffffff);
    const __m256i zero = _mm256_setzero_si256();
    const __m256i low = _mm256_and_si256(first, magnitude);
    const __m256i high = _mm256_and_si256(second, magnitude);
    const struct nvfp4_limits limits = nvfp4_limits(scale, exponent);
    const __m256i power = _mm256_set1_epi32((int)limits.power);
    __m256i codes[2] = {zero, zero};

// Each limit in turn is set against all sixteen magnitudes. A comparison
// leaves minus one where a magnitude is above the limit.
#define NVFP4_ABOVE(i)                                                                        \
    do {                                                                                      \
        const __m256i limit =                                                                 \
            _mm256_add_epi32(_mm256_set1_epi32((int)limits.middles[i]), power);               \
                                                                                              \
        codes[0] = _mm256_sub_epi32(codes[0], _mm256_cmpgt_epi32(low, limit));                \
        codes[1] = _mm256_sub_epi32(codes[1], _mm256_cmpgt_epi32(high, limit));               \
    } while (0)
    NVFP4_ABOVE(0);
    NVFP4_ABOVE(1);
    NVFP4_ABOVE(2);
    NVFP4_ABOVE(3);
    NVFP4_ABOVE(4);
    NVFP4_ABOVE(5);
    NVFP4_ABOVE(6);
#undef NVFP4_ABOVE
    // The sign of a float goes to bit 3 of its code, unless the code is
    // zero.
    const __m256i sign = _mm256_set1_epi32(8);

    codes[0] = _mm256_or_si256(
        codes[0], _mm256_and_si256(_mm256_and_si256(_mm256_srli_epi32(first, 28), sign),
                                   _mm256_cmpgt_epi32(codes[0], zero)));
    codes[1] = _mm256_or_si256(
        codes[1], _mm256_and_si256(_mm256_and_si256(_mm256_srli_epi32(second, 28), sign),
                                   _mm256_cmpgt_epi32(codes[1], zero)));
    // Two codes to a byte, the first of them in its low half. The byte is
    // the lowest of 32 bits, and the four such bytes of each half of the
    // register are put next to each other: 0, 4, 8 and 12 are their
    // places. The packing works on the halves of a register apart, which
    // leaves the bytes of elements 0 to 3 and 8 to 11 in the one half and
    // the rest in the other: two bytes of the one and two of the other in
    // turn is their order.
    const __m256i pairs = _mm256_madd_epi16(_mm256_packs_epi32(codes[0], codes[1]),
                                            _mm256_set1_epi32(0x00100001));
    const __m256i bytes = _mm256_shuffle_epi8(pairs, _mm256_set1_epi32(0x0c080400));

    _mm_storel_epi64((__m128i *)elements,
                     _mm_unpacklo_epi16(_mm256_castsi256_si128(bytes),
                                        _mm256_extracti128_si256(bytes, 1)));
}

NVFP4_AVX2 void nvfp4_quantize_avx2(struct nvfp4 *matrix, const float *values)
{
    const __m256i magnitude = _mm256_set1_epi32(0x7fffffff);
    const size_t count = matrix->rows * matrix->length;
    __m256i largest = _mm256_setzero_si256();

    for (size_t i = 0; i < count; i += 8) {
        largest = _mm256_max_epu32(largest,
                                   _mm256_and_si256(nvfp4_load_avx2(values + i), magnitude));
    }
    matrix->exponent = nvfp4_exponent(nvfp4_largest_avx2(largest));

    for (size_t group = 0; group < count; group += NVFP4_GROUP) {
        uint8_t *const scales = matrix->scales + group / NVFP4_BLOCK;

        for (size_t block = 0; block < NVFP4_GROUP / NVFP4_BLOCK; block++) {
            const float *const floats = values + group + NVFP4_BLOCK * block;
            const __m256i first = _mm256_and_si256(nvfp4_load_avx2(floats), magnitude);
            const __m256i second = _mm256_and_si256(nvfp4_load_avx2(floats + 8), magnitude);

            scales[block] = nvfp4_scale(nvfp4_largest_avx2(_mm256_max_epu32(first, second)),
                                        matrix->exponent);
        }
        nvfp4_gather(scales);

        for (size_t block = 0; block < NVFP4_GROUP / NVFP4_BLOCK; block++) {
            const float *const floats = values + group + NVFP4_BLOCK * block;
            uint8_t *const elements = matrix->elements + (group + NVFP4_BLOCK * block) / 2;

            // Under the scale zero every element is zero.
            if (scales[block] == 0) {
                memset(elements, 0, NVFP4_BLOCK / 2);
                continue;
            }
            nvfp4_block_avx2(elements, nvfp4_load_avx2(floats), nvfp4_load_avx2(floats + 8),
                             scales[block], matrix->exponent);
        }
    }
}

// The elements that the vector code multiplies at a time: the four groups
// of a quad, and then what a vector has left after its quads, a group at a
// time.
enum : size_t { NVFP4_QUAD = 4 * NVFP4_GROUP };

// A piece of the vectors of one side of a tile, made ready to be
// multiplied: a quad or a group, in four parts, which are the groups of
// the quad or the blocks of the group.
//
// The exponents of the scales of a group differ by one at most, so a scale
// is its mantissa, or twice its mantissa, times one power of two for its
// part: 30 at most times that power. An element here is twice its value
// times that factor, 360 at most, and the power of two is kept for each
// part. The products of the elements of two parts then add up to less
// than 2^23, and the sum is shifted by the two powers.
//
// The elements of the four parts are woven into each other: of every
// eight in a row, two belong to each part in turn. A register holds
// sixteen, and the instruction that multiplies two registers adds the
// products of each two neighbours, so each of its eight sums is that of
// one part, and the sum four places further on is that of the same part.
// Both sides of a product are in the same order, which is all that a sum
// of products asks of it.
struct nvfp4_folded {
    // A quad fills the elements of a vector, a group the first quarter of
    // them.
    alignas(32) int16_t elements[NVFP4_TILE][NVFP4_QUAD];
    // For each vector, the powers of two of its four parts: the exponent
    // of a scale that the factor is the mantissa of, less one.
    alignas(32) int64_t exponents[NVFP4_TILE][4];
};

// What the scales in a register are made of: the mantissas, and the
// exponents with the lowest counting as one.
NVFP4_AVX2_INLINE void nvfp4_scales_avx2(__m128i *mantissas, __m128i *exponents, __m128i bytes)
{
    const __m128i fields = _mm_and_si128(_mm_srli_epi16(bytes, 3), _mm_set1_epi8(15));

    *mantissas = _mm_or_si128(
        _mm_and_si128(bytes, _mm_set1_epi8(7)),
        _mm_and_si128(_mm_cmpgt_epi8(fields, _mm_setzero_si128()), _mm_set1_epi8(8)));
    *exponents = _mm_max_epu8(fields, _mm_set1_epi8(1));
}

// The 32 bytes of a register hold 64 elements, four bytes of each part in
// turn, and `factors` holds the factor of each four bytes in the lowest
// byte of 32 bits. The elements become four registers of sixteen: their
// halves are looked up, the low four bits of the bytes and the high four
// apart, and a multiplication by the factors widens each to 16 bits. It
// takes the bytes at even places with the factors there and those at odd
// places with the factors moved to them.
NVFP4_AVX2_INLINE void nvfp4_widen_avx2(__m256i *to, __m256i woven, __m256i factors)
{
    const __m256i nibble = _mm256_set1_epi8(15);
    const __m256i halves = _mm256_broadcastsi128_si256(
        _mm_loadu_si128((const __m128i *)nvfp4_halves));
    const __m256i even = _mm256_or_si256(factors, _mm256_slli_epi32(factors, 16));
    const __m256i odd = _mm256_slli_epi16(even, 8);
    const __m256i lows = _mm256_shuffle_epi8(halves, _mm256_and_si256(woven, nibble));
    const __m256i highs = _mm256_shuffle_epi8(
        halves, _mm256_and_si256(_mm256_srli_epi16(woven, 4), nibble));

    _mm256_store_si256(to, _mm256_maddubs_epi16(even, lows));
    _mm256_store_si256(to + 1, _mm256_maddubs_epi16(odd, lows));
    _mm256_store_si256(to + 2, _mm256_maddubs_epi16(even, highs));
    _mm256_store_si256(to + 3, _mm256_maddubs_epi16(odd, highs));
}

// Folds the quad that begins at element `at` of each of the given vectors:
// its parts are its groups.
NVFP4_AVX2 void nvfp4_fold_quad_avx2(struct nvfp4_folded *folded, const struct nvfp4 *matrix,
                                     size_t row, size_t rows, size_t at)
{
    for (size_t r = 0; r < rows; r++) {
        const uint8_t *const elements =
            matrix->elements + nvfp4_elements_bytes(row + r, matrix->length) + at / 2;
        const uint8_t *const scales =
            matrix->scales + nvfp4_scales_bytes(row + r, matrix->length) + at / NVFP4_BLOCK;
        // The sixteen scales, a group in every four bytes.
        const __m128i bytes = _mm_loadu_si128((const __m128i *)scales);
        __m128i mantissas;
        __m128i exponents;

        nvfp4_scales_avx2(&mantissas, &exponents, bytes);
        // The lowest exponent of each group among its scales that are not
        // zero, in the lowest byte of the group with zeros above it, which
        // the shifts bring in, and then in all four bytes. A group of
        // zeros gets 255 there. Its factors are zero, and so is every
        // product that its power of two would shift.
        __m128i lowest = _mm_or_si128(exponents, _mm_cmpeq_epi8(bytes, _mm_setzero_si128()));

        lowest = _mm_min_epu8(lowest, _mm_srli_epi16(lowest, 8));
        lowest = _mm_min_epu8(lowest, _mm_srli_epi32(lowest, 16));
        _mm256_store_si256((__m256i *)folded->exponents[r],
                           _mm256_add_epi64(_mm256_cvtepu32_epi64(lowest),
                                            _mm256_set1_epi64x(-1)));
        lowest = _mm_shuffle_epi8(
            lowest, _mm_setr_epi8(0, 0, 0, 0, 4, 4, 4, 4, 8, 8, 8, 8, 12, 12, 12, 12));
        // The factor of a block: its mantissa, and twice that where its
        // exponent is above the lowest.
        const __m128i factors = _mm_add_epi8(
            mantissas, _mm_and_si128(mantissas, _mm_cmpgt_epi8(exponents, lowest)));
        // The factors as the registers below take them: those of blocks 0
        // and 2 of the four groups, and those of blocks 1 and 3.
        const __m128i order = _mm_shuffle_epi8(
            factors, _mm_setr_epi8(0, 4, 8, 12, 2, 6, 10, 14, 1, 5, 9, 13, 3, 7, 11, 15));
        const __m256i factors02 = _mm256_cvtepu8_epi32(order);
        const __m256i factors13 = _mm256_cvtepu8_epi32(_mm_srli_si128(order, 8));

        // The elements of the four groups, 32 bytes each, are woven four
        // bytes at a time: a register then holds four bytes of each group
        // in turn, from one block in its low half and from another in its
        // high half.
        const __m256i group0 = _mm256_loadu_si256((const __m256i *)(elements));
        const __m256i group1 = _mm256_loadu_si256((const __m256i *)(elements + 32));
        const __m256i group2 = _mm256_loadu_si256((const __m256i *)(elements + 64));
        const __m256i group3 = _mm256_loadu_si256((const __m256i *)(elements + 96));
        const __m256i low01 = _mm256_unpacklo_epi32(group0, group1);
        const __m256i high01 = _mm256_unpackhi_epi32(group0, group1);
        const __m256i low23 = _mm256_unpacklo_epi32(group2, group3);
        const __m256i high23 = _mm256_unpackhi_epi32(group2, group3);
        __m256i *const to = (__m256i *)folded->elements[r];

        nvfp4_widen_avx2(to, _mm256_unpacklo_epi64(low01, low23), factors02);
        nvfp4_widen_avx2(to + 4, _mm256_unpackhi_epi64(low01, low23), factors02);
        nvfp4_widen_avx2(to + 8, _mm256_unpacklo_epi64(high01, high23), factors13);
        nvfp4_widen_avx2(to + 12, _mm256_unpackhi_epi64(high01, high23), factors13);
    }
}

// Folds the group that begins at element `at` of each of the given
// vectors: its parts are its blocks, and the factor of a block is the
// mantissa of its scale.
NVFP4_AVX2 void nvfp4_fold_group_avx2(struct nvfp4_folded *folded, const struct nvfp4 *matrix,
                                      size_t row, size_t rows, size_t at)
{
    for (size_t r = 0; r < rows; r++) {
        const uint8_t *const elements =
            matrix->elements + nvfp4_elements_bytes(row + r, matrix->length) + at / 2;
        const uint8_t *const scales =
            matrix->scales + nvfp4_scales_bytes(row + r, matrix->length) + at / NVFP4_BLOCK;
        __m128i mantissas;
        __m128i exponents;

        nvfp4_scales_avx2(&mantissas, &exponents, _mm_loadu_si32(scales));
        _mm256_store_si256((__m256i *)folded->exponents[r],
                           _mm256_add_epi64(_mm256_cvtepu8_epi64(exponents),
                                            _mm256_set1_epi64x(-1)));
        // The 32 bytes of the group, eight of each block, become four of
        // each block in turn: the first four of each in the low half of
        // the register and the other four in its high half.
        const __m256i woven = _mm256_permutevar8x32_epi32(
            _mm256_loadu_si256((const __m256i *)elements),
            _mm256_setr_epi32(0, 2, 4, 6, 1, 3, 5, 7));

        nvfp4_widen_avx2((__m256i *)folded->elements[r], woven,
                         _mm256_cvtepu8_epi32(_mm_shuffle_epi32(mantissas, 0)));
    }
}

// The assembly below names the vectors of a piece by their distance in
// bytes.
static_assert(sizeof(int16_t[NVFP4_QUAD]) == 512);

// Adds the dots of a pair of vectors over a piece to the total of the
// pair, which holds the share of each of the four parts apart. The dots
// come as eight sums, those of the four parts twice, and each part is
// shifted by the powers of two that its scales left out.
NVFP4_AVX2_INLINE void nvfp4_total_avx2(__m256i *total, __m256i dots, __m256i left,
                                        const int64_t right[static 4])
{
    const __m128i parts = _mm_add_epi32(_mm256_castsi256_si128(dots),
                                        _mm256_extracti128_si256(dots, 1));
    const __m256i shifts = _mm256_add_epi64(left, _mm256_load_si256((const __m256i *)right));

    *total = _mm256_add_epi64(*total, _mm256_sllv_epi64(_mm256_cvtepi32_epi64(parts), shifts));
}

// The loops over the registers of a piece are written in assembly, every
// step of them. Left to the compiler, each sum moves from one register to
// another and back on every step, and the count of the loop is one more
// thing for the processor to predict: together a third of the time on some
// processors. The compiler still chooses the registers.

// One vector of the left with four of the right: a step takes a register
// of each.
#define NVFP4_STEP4(at)                                                                       \
    "vmovdqa " #at "(%[x]), %[u]\n\t"                                                         \
    "vpmaddwd " #at "(%[y]), %[u], %[p0]\n\t"                                                 \
    "vpmaddwd " #at "+512(%[y]), %[u], %[p1]\n\t"                                             \
    "vpmaddwd " #at "+1024(%[y]), %[u], %[p2]\n\t"                                            \
    "vpmaddwd " #at "+1536(%[y]), %[u], %[p3]\n\t"                                            \
    "vpaddd %[p0], %[d0], %[d0]\n\t"                                                          \
    "vpaddd %[p1], %[d1], %[d1]\n\t"                                                          \
    "vpaddd %[p2], %[d2], %[d2]\n\t"                                                          \
    "vpaddd %[p3], %[d3], %[d3]\n\t"

#define NVFP4_STEPS4(steps)                                                                   \
    __asm__(steps                                                                             \
            : [d0] "+x"(d0), [d1] "+x"(d1), [d2] "+x"(d2), [d3] "+x"(d3), [u] "=&x"(u),       \
              [p0] "=&x"(p0), [p1] "=&x"(p1), [p2] "=&x"(p2), [p3] "=&x"(p3)                  \
            : [x] "r"(x), [y] "r"(y), "m"(*left), "m"(*right))

NVFP4_AVX2_INLINE void nvfp4_pairs4_avx2(__m256i totals[static 4],
                                         const struct nvfp4_folded *left, size_t i,
                                         const struct nvfp4_folded *right, size_t j, bool quad)
{
    const int16_t *const x = left->elements[i];
    const int16_t *const y = right->elements[j];
    const __m256i exponents = _mm256_load_si256((const __m256i *)left->exponents[i]);
    __m256i d0 = _mm256_setzero_si256();
    __m256i d1 = _mm256_setzero_si256();
    __m256i d2 = _mm256_setzero_si256();
    __m256i d3 = _mm256_setzero_si256();
    __m256i u, p0, p1, p2, p3;

    if (quad) {
        NVFP4_STEPS4(NVFP4_STEP4(0) NVFP4_STEP4(32) NVFP4_STEP4(64) NVFP4_STEP4(96)
                     NVFP4_STEP4(128) NVFP4_STEP4(160) NVFP4_STEP4(192) NVFP4_STEP4(224)
                     NVFP4_STEP4(256) NVFP4_STEP4(288) NVFP4_STEP4(320) NVFP4_STEP4(352)
                     NVFP4_STEP4(384) NVFP4_STEP4(416) NVFP4_STEP4(448) NVFP4_STEP4(480));
    } else {
        NVFP4_STEPS4(NVFP4_STEP4(0) NVFP4_STEP4(32) NVFP4_STEP4(64) NVFP4_STEP4(96));
    }
    nvfp4_total_avx2(&totals[0], d0, exponents, right->exponents[j]);
    nvfp4_total_avx2(&totals[1], d1, exponents, right->exponents[j + 1]);
    nvfp4_total_avx2(&totals[2], d2, exponents, right->exponents[j + 2]);
    nvfp4_total_avx2(&totals[3], d3, exponents, right->exponents[j + 3]);
}

// One vector of the left with one of the right: a step takes two registers
// of each, with a sum for each of the two.
#define NVFP4_STEP1(at)                                                                       \
    "vmovdqa " #at "(%[x]), %[u0]\n\t"                                                        \
    "vmovdqa " #at "+32(%[x]), %[u1]\n\t"                                                     \
    "vpmaddwd " #at "(%[y]), %[u0], %[u0]\n\t"                                                \
    "vpmaddwd " #at "+32(%[y]), %[u1], %[u1]\n\t"                                             \
    "vpaddd %[u0], %[d0], %[d0]\n\t"                                                          \
    "vpaddd %[u1], %[d1], %[d1]\n\t"

#define NVFP4_STEPS1(steps)                                                                   \
    __asm__(steps                                                                             \
            : [d0] "+x"(d0), [d1] "+x"(d1), [u0] "=&x"(u0), [u1] "=&x"(u1)                    \
            : [x] "r"(x), [y] "r"(y), "m"(*left), "m"(*right))

NVFP4_AVX2_INLINE void nvfp4_pairs1_avx2(__m256i *total, const struct nvfp4_folded *left,
                                         size_t i, const struct nvfp4_folded *right, size_t j,
                                         bool quad)
{
    const int16_t *const x = left->elements[i];
    const int16_t *const y = right->elements[j];
    __m256i d0 = _mm256_setzero_si256();
    __m256i d1 = _mm256_setzero_si256();
    __m256i u0, u1;

    if (quad) {
        NVFP4_STEPS1(NVFP4_STEP1(0) NVFP4_STEP1(64) NVFP4_STEP1(128) NVFP4_STEP1(192)
                     NVFP4_STEP1(256) NVFP4_STEP1(320) NVFP4_STEP1(384) NVFP4_STEP1(448));
    } else {
        NVFP4_STEPS1(NVFP4_STEP1(0) NVFP4_STEP1(64));
    }
    nvfp4_total_avx2(total, _mm256_add_epi32(d0, d1),
                     _mm256_load_si256((const __m256i *)left->exponents[i]),
                     right->exponents[j]);
}

// Every vector of the left with every vector of the right, over a piece
// that both are folded for.
NVFP4_AVX2_INLINE void nvfp4_pairs_avx2(__m256i totals[static NVFP4_TILE][NVFP4_TILE],
                                        const struct nvfp4_folded *left, size_t a_rows,
                                        const struct nvfp4_folded *right, size_t b_rows,
                                        bool quad)
{
    for (size_t i = 0; i < a_rows; i++) {
        size_t j = 0;

        for (; j + 4 <= b_rows; j += 4) {
            nvfp4_pairs4_avx2(&totals[i][j], left, i, right, j, quad);
        }
        for (; j < b_rows; j++) {
            nvfp4_pairs1_avx2(&totals[i][j], left, i, right, j, quad);
        }
    }
}

NVFP4_AVX2 void nvfp4_tile_avx2(int64_t sums[static NVFP4_TILE * NVFP4_TILE],
                                const struct nvfp4 *a, size_t a_row, size_t a_rows,
                                const struct nvfp4 *b, size_t b_row, size_t b_rows)
{
    struct nvfp4_folded left;
    struct nvfp4_folded right;
    __m256i totals[NVFP4_TILE][NVFP4_TILE];
    size_t at = 0;

    for (size_t i = 0; i < a_rows; i++) {
        for (size_t j = 0; j < b_rows; j++) {
            totals[i][j] = _mm256_setzero_si256();
        }
    }
    for (; a->length - at >= NVFP4_QUAD; at += NVFP4_QUAD) {
        nvfp4_fold_quad_avx2(&left, a, a_row, a_rows, at);
        nvfp4_fold_quad_avx2(&right, b, b_row, b_rows, at);
        nvfp4_pairs_avx2(totals, &left, a_rows, &right, b_rows, true);
    }
    for (; at < a->length; at += NVFP4_GROUP) {
        nvfp4_fold_group_avx2(&left, a, a_row, a_rows, at);
        nvfp4_fold_group_avx2(&right, b, b_row, b_rows, at);
        nvfp4_pairs_avx2(totals, &left, a_rows, &right, b_rows, false);
    }
    // The four shares of each total.
    for (size_t i = 0; i < a_rows; i++) {
        for (size_t j = 0; j < b_rows; j++) {
            const __m128i halves = _mm_add_epi64(_mm256_castsi256_si128(totals[i][j]),
                                                 _mm256_extracti128_si256(totals[i][j], 1));

            sums[NVFP4_TILE * i + j] +=
                _mm_cvtsi128_si64(halves) + _mm_extract_epi64(halves, 1);
        }
    }
}

#endif

struct nvfp4_backend {
    bool (*scales_valid)(const uint8_t *scales, size_t groups);
    void (*quantize)(struct nvfp4 *matrix, const float *values);
    void (*tile)(int64_t sums[static NVFP4_TILE * NVFP4_TILE], const struct nvfp4 *a,
                 size_t a_row, size_t a_rows, const struct nvfp4 *b, size_t b_row,
                 size_t b_rows);
};

static const struct nvfp4_backend nvfp4_portable = {
    .scales_valid = nvfp4_scales_valid_portable,
    .quantize = nvfp4_quantize_portable,
    .tile = nvfp4_tile_portable,
};

#if defined(CPU_X86_64)

static const struct nvfp4_backend nvfp4_avx2 = {
    .scales_valid = nvfp4_scales_valid_avx2,
    .quantize = nvfp4_quantize_avx2,
    .tile = nvfp4_tile_avx2,
};

#endif

static const struct nvfp4_backend *nvfp4_select(void)
{
#if defined(CPU_X86_64)
    if ((cpu_features() & CPU_AVX2) != 0) {
        return &nvfp4_avx2;
    }
#endif
    return &nvfp4_portable;
}

bool nvfp4_valid(const struct nvfp4 *matrix)
{
    if (matrix->length % NVFP4_GROUP != 0 || matrix->length > NVFP4_LENGTH_MAX ||
        matrix->exponent < NVFP4_EXPONENT_MIN || matrix->exponent > NVFP4_EXPONENT_MAX) {
        return false;
    }
    return nvfp4_select()->scales_valid(matrix->scales,
                                        matrix->rows * (matrix->length / NVFP4_GROUP));
}

void nvfp4_quantize(struct nvfp4 *matrix, const float *values)
{
    assert(matrix->length % NVFP4_GROUP == 0 && matrix->length <= NVFP4_LENGTH_MAX);
    nvfp4_select()->quantize(matrix, values);
}

void nvfp4_values(float *values, const struct nvfp4 *matrix)
{
    assert(nvfp4_valid(matrix));
    const size_t blocks = nvfp4_scales_bytes(matrix->rows, matrix->length);

    for (size_t block = 0; block < blocks; block++) {
        const uint8_t *const elements = matrix->elements + block * (NVFP4_BLOCK / 2);
        const uint8_t scale = matrix->scales[block];
        const int mantissa = nvfp4_scale_mantissa(scale);
        const int exponent = nvfp4_scale_exponent(scale) - 11 + matrix->exponent;
        float *const to = values + block * NVFP4_BLOCK;

        for (size_t i = 0; i < NVFP4_BLOCK / 2; i++) {
            to[2 * i] = nvfp4_nearest(nvfp4_halves[elements[i] & 15] * mantissa, exponent);
            to[2 * i + 1] = nvfp4_nearest(nvfp4_halves[elements[i] >> 4] * mantissa, exponent);
        }
    }
}

// The sums of a product, as integers or as floats: one of the two outputs
// is null.
static void nvfp4_multiply(int64_t *sums, float *product, const struct nvfp4 *a,
                           const struct nvfp4 *b)
{
    assert(nvfp4_valid(a) && nvfp4_valid(b));
    assert(a->length == b->length);
    const struct nvfp4_backend *const backend = nvfp4_select();
    const int exponent = a->exponent + b->exponent + NVFP4_SUM_EXPONENT;

    for (size_t a_row = 0; a_row < a->rows; a_row += NVFP4_TILE) {
        const size_t a_rows = a->rows - a_row < NVFP4_TILE ? a->rows - a_row : NVFP4_TILE;

        for (size_t b_row = 0; b_row < b->rows; b_row += NVFP4_TILE) {
            const size_t b_rows = b->rows - b_row < NVFP4_TILE ? b->rows - b_row : NVFP4_TILE;
            int64_t tile[NVFP4_TILE * NVFP4_TILE] = {0};

            backend->tile(tile, a, a_row, a_rows, b, b_row, b_rows);
            for (size_t i = 0; i < a_rows; i++) {
                for (size_t j = 0; j < b_rows; j++) {
                    const size_t at = (a_row + i) * b->rows + b_row + j;

                    if (sums != nullptr) {
                        sums[at] = tile[NVFP4_TILE * i + j];
                    } else {
                        product[at] = nvfp4_nearest(tile[NVFP4_TILE * i + j], exponent);
                    }
                }
            }
        }
    }
}

void nvfp4_sums(int64_t *sums, const struct nvfp4 *a, const struct nvfp4 *b)
{
    nvfp4_multiply(sums, nullptr, a, b);
}

void nvfp4_product(float *product, const struct nvfp4 *a, const struct nvfp4 *b)
{
    nvfp4_multiply(nullptr, product, a, b);
}

// The product on a card.
//
// Each kind of card (card.h) has a program of its own for the product. Both
// programs read a matrix where the same functions put it, in the records
// that are described here, and both leave the sums that the processor
// computes. This is the program for the cards of the PTX kind; the one for
// the others follows it.
//
// A card of the RTX 50 series multiplies numbers of this format in its
// tensor cores, by an instruction that the 32 threads of a warp execute
// together. It takes one group of sixteen vectors and of eight others,
// elements and scales, from the registers of the threads, and leaves in
// them the 128 sums of the products of each of the sixteen with each of
// the eight, as floats. A sum is exact: the scales of a group lie close
// enough together for it to fit a float, which is what the rule of
// NVFP4_GROUP is for. A product of matrices is what is built around that
// instruction: where its bytes come from, how its results add up, and how
// the work is shared out.
//
// The bytes. A thread holds, of one vector of the sixteen and of one of
// the eight, two words of four bytes in each of two registers, and so do
// the three threads beside it; of the scales, the four of one vector in
// one register. Loaded from the arrays of a matrix, where a vector follows
// the other, every register of a warp would be gathered from eight places,
// and the loads would take longer than the multiplication. So a card keeps
// a matrix by records. A record is one group of NVFP4_CARD_VECTORS
// vectors: the 32 bytes of elements of each of them in turn, and then the
// four scales of each. The eight words of a vector's elements lie in the
// order 0, 4, 1, 5, 2, 6, 3, 7, which puts next to each other the two
// that one thread takes. One load then fills a register of every thread of
// a warp from 128 or 256 bytes in a row. The records of a matrix follow
// each other by the vectors, and for the same vectors by the groups. A
// matrix whose vectors do not fill its last records has zeros there:
// vectors of zeros under scales of zero, which add nothing to any sum.
//
// The work. A warp multiplies 32 vectors of the one matrix, a record of it,
// with sixteen of the other, half a record: four instructions to a group,
// after ten loads. The loads all come first: a thread that waits for bytes
// between two instructions keeps the tensor cores waiting. A block is four
// warps, two times 32 vectors by two times sixteen, so that each record
// that a warp loads is loaded by its neighbour as well; of the blocks that
// were tried, these were the fastest. The blocks of a product are numbered
// along the second matrix first.
//
// The sums. A sum over a whole vector fits no float, and to take the
// integer of every result from its bits and add it in 64 bits makes a
// product take about half as long again. So a thread adds the results of a
// pair of vectors as floats for as long as that is exact, and it knows when
// it is not: it adds twice, rounding down and rounding up, and the two sums
// are the same float if and only if the exact sum is one. Where they
// differ, for any pair of an instruction in any thread of the warp, the
// whole warp takes the floats of that instruction's pairs, as they were
// before, to integers of 64 bits, and their sums start again from the new
// results. At the end a sum is its integer and what its float holds. On
// numbers that are spread as the weights of a layer are, many near zero
// and few far from it, nearly every sum stays a float throughout; on
// numbers that are made to spread widely nearly every instruction goes to
// the integers, and the product takes up to a quarter longer than it would
// with integers alone. The result is the same sum whichever way it went.
//
// A float is turned into its integer, and a sum into the nearest float,
// with shifts and additions on their bits, as nvfp4_nearest() does it. The
// conversions of the card are not used: the one to 64 bits takes the time
// of several instructions of the tensor cores.
//
// The registers. A card runs as many warps at a time as it has registers
// for, so what a thread keeps through the loop is what the loop needs and
// nothing else: the place of the tile, which only the end needs again, is
// worked out a second time there.

enum : size_t {
    // What a vector has in a record: the elements of a group, and its
    // scales.
    NVFP4_CARD_ELEMENTS = NVFP4_GROUP / 2,
    NVFP4_CARD_SCALES = NVFP4_GROUP / NVFP4_BLOCK,
    NVFP4_CARD_RECORD = NVFP4_CARD_VECTORS * (NVFP4_CARD_ELEMENTS + NVFP4_CARD_SCALES),
    // The records that pass through the stack at a time on their way to a
    // card or from one.
    NVFP4_CARD_RECORDS = 16,
    // The vectors of the two matrices that a warp multiplies, and the
    // warps of a block along each.
    NVFP4_CARD_TILE_A = NVFP4_CARD_VECTORS,
    NVFP4_CARD_TILE_B = NVFP4_CARD_VECTORS / 2,
    NVFP4_CARD_BLOCK = 2,
    NVFP4_CARD_THREADS = NVFP4_CARD_BLOCK * NVFP4_CARD_BLOCK * 32,
};

// The program names the parts of a record by their distance in bytes.
static_assert(NVFP4_CARD_VECTORS == 32 && NVFP4_CARD_ELEMENTS == 32 && NVFP4_CARD_SCALES == 4);
static_assert(NVFP4_CARD_RECORD == 1152);

// The instruction of the tensor cores: sixteen vectors by eight over 64
// elements of four bits, a scale of one byte to each sixteen.
#define NVFP4_CARD_MULTIPLY                                                                   \
    "mma.sync.aligned.m16n8k64.row.col.kind::mxf4nvf4.block_scale.scale_vec::4X"              \
    ".f32.e2m1.e2m1.f32.ue4m3 "

// The registers of a thread.
//
// Its place: the lane of the thread in its warp and the warp in its block;
// the vector of eight that the thread holds two words of, and which two;
// the tiles of the warp; the first vectors of the tile, and later those of
// the thread's own results.
//
// What it loads for a group: for each half of the 32 vectors, %a0 and %a1,
// four registers of elements and one of scales; for each half of the
// sixteen, %b0 and %b1, two and one.
//
// Its sums: an instruction leaves the thread four results in %d, those of
// two vectors with two. %f and %n are the float and the integer of each of
// the sixteen pairs that the four instructions of a group give it, named by
// the halves that the instruction took, and %g is a float on its way to
// %f.
#define NVFP4_CARD_REGISTERS                                                                  \
    ".reg .u32 %lane, %warp, %vector, %quarter, %tile_a, %tile_b, %half, %left;\n"            \
    ".reg .u64 %rows_a, %rows_b, %row, %column, %at_a, %at_b, %at_sa, %at_sb, %out;\n"        \
    ".reg .b32 %a0_<4>, %a1_<4>, %sa<2>, %b0_<2>, %b1_<2>, %sb<2>;\n"                         \
    ".reg .f32 %zero, %low, %d<4>, %g<4>;\n"                                                  \
    ".reg .f32 %f00_<4>, %f01_<4>, %f10_<4>, %f11_<4>;\n"                                     \
    ".reg .s64 %n00_<4>, %n01_<4>, %n10_<4>, %n11_<4>;\n"                                     \
    ".reg .pred %p, %p2, %inexact, %any;\n"                                                   \
    ".reg .u32 %t32, %u32, %bits, %up, %exponent;\n"                                          \
    ".reg .u64 %t64, %u64, %sign, %magnitude, %dropped;\n"                                    \
    ".reg .b32 %w, %e, %m, %h, %s, %c;\n"                                                     \
    ".reg .s64 %v;\n"

// The place of a thread. The blocks are numbered along the second matrix
// first, p_across of them, and the four warps of a block likewise. A tile
// is 32 vectors of the first matrix and sixteen of the second.
#define NVFP4_CARD_PLACE                                                                      \
    "mov.u32 %t32, %tid.x;\n"                                                                 \
    "and.b32 %lane, %t32, 31;\n"                                                              \
    "shr.u32 %warp, %t32, 5;\n"                                                               \
    "shr.u32 %vector, %lane, 2;\n"                                                            \
    "and.b32 %quarter, %lane, 3;\n"                                                           \
    "ld.param.u64 %t64, [p_across];\n"                                                        \
    "cvt.u32.u64 %u32, %t64;\n"                                                               \
    "mov.u32 %t32, %ctaid.x;\n"                                                               \
    "div.u32 %tile_a, %t32, %u32;\n"                                                          \
    "rem.u32 %tile_b, %t32, %u32;\n"                                                          \
    "shl.b32 %tile_a, %tile_a, 1;\n"                                                          \
    "shr.u32 %t32, %warp, 1;\n"                                                               \
    "add.u32 %tile_a, %tile_a, %t32;\n"                                                       \
    "shl.b32 %tile_b, %tile_b, 1;\n"                                                          \
    "and.b32 %t32, %warp, 1;\n"                                                               \
    "add.u32 %tile_b, %tile_b, %t32;\n"                                                       \
    "ld.param.u64 %rows_a, [p_rows_a];\n"                                                     \
    "ld.param.u64 %rows_b, [p_rows_b];\n"                                                     \
    "cvt.u64.u32 %row, %tile_a;\n"                                                            \
    "shl.b64 %row, %row, 5;\n"                                                                \
    "cvt.u64.u32 %column, %tile_b;\n"                                                         \
    "shl.b64 %column, %column, 4;\n"

// Where a thread reads. The records of the tile begin at the tile's number
// times the bytes of all groups of a record, for the second matrix at half
// its tile's number, of which the tile is the first half or the second.
// Within a record the thread takes its two words of the vectors of each
// eight, 256 bytes from one eight to the next, and the scales of one
// vector of each sixteen: the threads of a vector take those of the
// vector itself and of the one eight further on by turns, as the
// instruction wants them, and for the eight of the second matrix those of
// the vector itself.
#define NVFP4_CARD_ADDRESSES                                                                  \
    "ld.param.u64 %t64, [p_groups];\n"                                                        \
    "cvt.u32.u64 %left, %t64;\n"                                                              \
    "mul.lo.u64 %t64, %t64, 1152;\n"                                                          \
    "ld.param.u64 %at_a, [p_a];\n"                                                            \
    "cvt.u64.u32 %u64, %tile_a;\n"                                                            \
    "mad.lo.u64 %at_a, %u64, %t64, %at_a;\n"                                                  \
    "ld.param.u64 %at_b, [p_b];\n"                                                            \
    "shr.u32 %t32, %tile_b, 1;\n"                                                             \
    "cvt.u64.u32 %u64, %t32;\n"                                                               \
    "mad.lo.u64 %at_b, %u64, %t64, %at_b;\n"                                                  \
    "and.b32 %t32, %quarter, 1;\n"                                                            \
    "shl.b32 %t32, %t32, 5;\n"                                                                \
    "shl.b32 %u32, %vector, 2;\n"                                                             \
    "add.u32 %t32, %t32, %u32;\n"                                                             \
    "add.u32 %t32, %t32, 1024;\n"                                                             \
    "cvt.u64.u32 %u64, %t32;\n"                                                               \
    "add.u64 %at_sa, %at_a, %u64;\n"                                                          \
    "and.b32 %half, %tile_b, 1;\n"                                                            \
    "shl.b32 %t32, %half, 6;\n"                                                               \
    "add.u32 %t32, %t32, %u32;\n"                                                             \
    "add.u32 %t32, %t32, 1024;\n"                                                             \
    "cvt.u64.u32 %u64, %t32;\n"                                                               \
    "add.u64 %at_sb, %at_b, %u64;\n"                                                          \
    "shl.b32 %t32, %lane, 3;\n"                                                               \
    "cvt.u64.u32 %u64, %t32;\n"                                                               \
    "add.u64 %at_a, %at_a, %u64;\n"                                                           \
    "shl.b32 %t32, %half, 9;\n"                                                               \
    "cvt.u64.u32 %t64, %t32;\n"                                                               \
    "add.u64 %at_b, %at_b, %t64;\n"                                                           \
    "add.u64 %at_b, %at_b, %u64;\n"

// The ten loads of a group.
#define NVFP4_CARD_LOADS                                                                      \
    "ld.global.v2.b32 {%b0_0, %b0_1}, [%at_b];\n"                                             \
    "ld.global.v2.b32 {%b1_0, %b1_1}, [%at_b+256];\n"                                         \
    "ld.global.b32 %sb0, [%at_sb];\n"                                                         \
    "ld.global.b32 %sb1, [%at_sb+32];\n"                                                      \
    "ld.global.v2.b32 {%a0_0, %a0_2}, [%at_a];\n"                                             \
    "ld.global.v2.b32 {%a0_1, %a0_3}, [%at_a+256];\n"                                         \
    "ld.global.b32 %sa0, [%at_sa];\n"                                                         \
    "ld.global.v2.b32 {%a1_0, %a1_2}, [%at_a+512];\n"                                         \
    "ld.global.v2.b32 {%a1_1, %a1_3}, [%at_a+768];\n"                                         \
    "ld.global.b32 %sa1, [%at_sa+64];\n"

// A result is added to the float of its pair twice: rounded down, and
// rounded up into %g.
#define NVFP4_CARD_ADD(i, j, r)                                                               \
    "add.rm.f32 %low, %f" #i #j "_" #r ", %d" #r ";\n"                                        \
    "add.rp.f32 %g" #r ", %f" #i #j "_" #r ", %d" #r ";\n"

// One instruction, on half i of the 32 vectors and half j of the sixteen,
// and its four results. A comparison is true where the two sums differ,
// and the vote is true in every thread if it is in one: then the warp goes
// to the end of the program, where the floats of these four pairs are
// taken to the integers and %g becomes the result alone, and comes back.
// %g is the new float of the pair either way.
#define NVFP4_CARD_STEP(i, j)                                                                 \
    NVFP4_CARD_MULTIPLY                                                                       \
    "{%d0, %d1, %d2, %d3}, {%a" #i "_0, %a" #i "_1, %a" #i "_2, %a" #i "_3}, "                \
    "{%b" #j "_0, %b" #j "_1}, {%zero, %zero, %zero, %zero}, "                                \
    "%sa" #i ", {0, 0}, %sb" #j ", {0, 0};\n"                                                 \
    NVFP4_CARD_ADD(i, j, 0)                                                                   \
    "setp.neu.f32 %inexact, %low, %g0;\n"                                                     \
    NVFP4_CARD_ADD(i, j, 1)                                                                   \
    "setp.neu.f32 %p, %low, %g1;\n"                                                           \
    "or.pred %inexact, %inexact, %p;\n"                                                       \
    NVFP4_CARD_ADD(i, j, 2)                                                                   \
    "setp.neu.f32 %p, %low, %g2;\n"                                                           \
    "or.pred %inexact, %inexact, %p;\n"                                                       \
    NVFP4_CARD_ADD(i, j, 3)                                                                   \
    "setp.neu.f32 %p, %low, %g3;\n"                                                           \
    "or.pred %inexact, %inexact, %p;\n"                                                       \
    "vote.sync.any.pred %any, %inexact, 0xffffffff;\n"                                        \
    "@%any bra L_integers" #i #j ";\n"                                                        \
    "L_floats" #i #j ":\n"                                                                    \
    "mov.f32 %f" #i #j "_0, %g0;\n"                                                           \
    "mov.f32 %f" #i #j "_1, %g1;\n"                                                           \
    "mov.f32 %f" #i #j "_2, %g2;\n"                                                           \
    "mov.f32 %f" #i #j "_3, %g3;\n"

// The integer of a float, into %v. A float here is a whole number of units
// of 2^-20 and below 2^42, so it is its mantissa of 24 bits, the highest
// of which is not stored, 38 places up and then down by 168 less its
// exponent field: no bit is lost on the way down. The sign is given to the
// mantissa while it has 32 bits. A zero has the field zero and no highest
// bit.
#define NVFP4_CARD_INTEGER(from)                                                              \
    "mov.b32 %w, " from ";\n"                                                                 \
    "shr.u32 %e, %w, 23;\n"                                                                   \
    "and.b32 %e, %e, 255;\n"                                                                  \
    "and.b32 %m, %w, 0x7fffff;\n"                                                             \
    "setp.ne.u32 %p, %e, 0;\n"                                                                \
    "selp.b32 %h, 0x800000, 0, %p;\n"                                                         \
    "or.b32 %m, %m, %h;\n"                                                                    \
    "shr.s32 %s, %w, 31;\n"                                                                   \
    "xor.b32 %m, %m, %s;\n"                                                                   \
    "sub.s32 %m, %m, %s;\n"                                                                   \
    "cvt.s64.s32 %v, %m;\n"                                                                   \
    "shl.b64 %v, %v, 38;\n"                                                                   \
    "sub.s32 %c, 168, %e;\n"                                                                  \
    "shr.s64 %v, %v, %c;\n"

// Where a warp goes when a sum of an instruction was not exact.
#define NVFP4_CARD_KEEP(i, j, r)                                                              \
    NVFP4_CARD_INTEGER("%f" #i #j "_" #r)                                                     \
    "add.s64 %n" #i #j "_" #r ", %n" #i #j "_" #r ", %v;\n"                                   \
    "mov.f32 %g" #r ", %d" #r ";\n"

#define NVFP4_CARD_INTEGERS(i, j)                                                             \
    "L_integers" #i #j ":\n"                                                                  \
    NVFP4_CARD_KEEP(i, j, 0)                                                                  \
    NVFP4_CARD_KEEP(i, j, 1)                                                                  \
    NVFP4_CARD_KEEP(i, j, 2)                                                                  \
    NVFP4_CARD_KEEP(i, j, 3)                                                                  \
    "bra L_floats" #i #j ";\n"

// The sum of a pair, into %v, and where it belongs. Result r of the
// instruction on the halves i and j is that of vector 16 i + 8 (r / 2) of
// the thread's eight with vector 8 j + r % 2 of its two. %p is whether the
// two matrices have these vectors, and %t64 is the number of the sum among
// those of the product.
#define NVFP4_CARD_SUM(i, j, r)                                                               \
    NVFP4_CARD_INTEGER("%f" #i #j "_" #r)                                                     \
    "add.s64 %v, %n" #i #j "_" #r ", %v;\n"                                                   \
    "add.u64 %t64, %row, 16*" #i "+8*(" #r "/2);\n"                                           \
    "setp.lt.u64 %p, %t64, %rows_a;\n"                                                        \
    "add.u64 %u64, %column, 8*" #j "+(" #r "&1);\n"                                           \
    "setp.lt.u64 %p2, %u64, %rows_b;\n"                                                       \
    "and.pred %p, %p, %p2;\n"                                                                 \
    "mad.lo.u64 %t64, %t64, %rows_b, %u64;\n"

#define NVFP4_CARD_STORE_SUM(i, j, r)                                                         \
    NVFP4_CARD_SUM(i, j, r)                                                                   \
    "shl.b64 %t64, %t64, 3;\n"                                                                \
    "add.u64 %t64, %out, %t64;\n"                                                             \
    "@%p st.global.s64 [%t64], %v;\n"

// The float of a sum, as nvfp4_nearest() computes it: the magnitude with
// its highest bit at the top of 64 bits, of which the upper 24 are the
// mantissa and the 40 below are dropped; up by one from more than half of
// the last place, and from half of it to an even mantissa. The mantissa is
// added to the exponent field with its highest bit, so %exponent is the
// field of a sum whose highest bit is bit 63, less one.
#define NVFP4_CARD_STORE_FLOAT(i, j, r)                                                       \
    NVFP4_CARD_SUM(i, j, r)                                                                   \
    "shl.b64 %t64, %t64, 2;\n"                                                                \
    "add.u64 %t64, %out, %t64;\n"                                                             \
    "shr.s64 %sign, %v, 63;\n"                                                                \
    "xor.b64 %magnitude, %v, %sign;\n"                                                        \
    "sub.u64 %magnitude, %magnitude, %sign;\n"                                                \
    "clz.b64 %c, %magnitude;\n"                                                               \
    "shl.b64 %u64, %magnitude, %c;\n"                                                         \
    "shr.u64 %dropped, %u64, 40;\n"                                                           \
    "cvt.u32.u64 %m, %dropped;\n"                                                             \
    "and.b64 %dropped, %u64, 0xffffffffff;\n"                                                 \
    "and.b32 %up, %m, 1;\n"                                                                   \
    "cvt.u64.u32 %u64, %up;\n"                                                                \
    "add.u64 %dropped, %dropped, %u64;\n"                                                     \
    "setp.gt.u64 %p2, %dropped, 0x8000000000;\n"                                              \
    "selp.u32 %up, 1, 0, %p2;\n"                                                              \
    "sub.u32 %bits, %exponent, %c;\n"                                                         \
    "shl.b32 %bits, %bits, 23;\n"                                                             \
    "add.u32 %bits, %bits, %m;\n"                                                             \
    "add.u32 %bits, %bits, %up;\n"                                                            \
    "cvt.u32.u64 %t32, %sign;\n"                                                              \
    "and.b32 %t32, %t32, 0x80000000;\n"                                                       \
    "or.b32 %bits, %bits, %t32;\n"                                                            \
    "setp.eq.u64 %p2, %magnitude, 0;\n"                                                       \
    "selp.u32 %bits, 0, %bits, %p2;\n"                                                        \
    "@%p st.global.u32 [%t64], %bits;\n"

// Something for each of the sixteen pairs of a thread.
#define NVFP4_CARD_PAIRS(PAIR)                                                                \
    PAIR(0, 0, 0) PAIR(0, 0, 1) PAIR(0, 0, 2) PAIR(0, 0, 3)                                   \
    PAIR(0, 1, 0) PAIR(0, 1, 1) PAIR(0, 1, 2) PAIR(0, 1, 3)                                   \
    PAIR(1, 0, 0) PAIR(1, 0, 1) PAIR(1, 0, 2) PAIR(1, 0, 3)                                   \
    PAIR(1, 1, 0) PAIR(1, 1, 1) PAIR(1, 1, 2) PAIR(1, 1, 3)

#define NVFP4_CARD_CLEAR(i, j, r)                                                             \
    "mov.s64 %n" #i #j "_" #r ", 0;\n"                                                        \
    "mov.f32 %f" #i #j "_" #r ", 0f00000000;\n"

// An entry. A block has four warps whatever the product, so a warp whose
// tile lies outside the product ends at once: beyond the vectors of the
// first matrix it has no record to load, and what it loaded would lie
// behind the memory of the matrix. A warp of a product without groups
// stores its zeros. `parameter` and `prepare` are what the entry has for
// itself before it stores, and STORE is how it stores a sum.
#define NVFP4_CARD_ENTRY(name, parameter, prepare, STORE)                                     \
    ".visible .entry " name "(.param .u64 p_a, .param .u64 p_b, .param .u64 p_out, "          \
    ".param .u64 p_rows_a, .param .u64 p_rows_b, .param .u64 p_groups, "                      \
    ".param .u64 p_across" parameter ")\n"                                                    \
    "{\n"                                                                                     \
    NVFP4_CARD_REGISTERS                                                                      \
    NVFP4_CARD_PLACE                                                                          \
    "setp.ge.u64 %p, %row, %rows_a;\n"                                                        \
    "@%p bra L_end;\n"                                                                        \
    "setp.ge.u64 %p, %column, %rows_b;\n"                                                     \
    "@%p bra L_end;\n"                                                                        \
    NVFP4_CARD_ADDRESSES                                                                      \
    "mov.f32 %zero, 0f00000000;\n"                                                            \
    NVFP4_CARD_PAIRS(NVFP4_CARD_CLEAR)                                                        \
    "setp.eq.u32 %p, %left, 0;\n"                                                             \
    "@%p bra L_sums;\n"                                                                       \
    "L_group:\n"                                                                              \
    NVFP4_CARD_LOADS                                                                          \
    NVFP4_CARD_STEP(0, 0)                                                                     \
    NVFP4_CARD_STEP(0, 1)                                                                     \
    NVFP4_CARD_STEP(1, 0)                                                                     \
    NVFP4_CARD_STEP(1, 1)                                                                     \
    "add.u64 %at_a, %at_a, 1152;\n"                                                           \
    "add.u64 %at_sa, %at_sa, 1152;\n"                                                         \
    "add.u64 %at_b, %at_b, 1152;\n"                                                           \
    "add.u64 %at_sb, %at_sb, 1152;\n"                                                         \
    "sub.u32 %left, %left, 1;\n"                                                              \
    "setp.ne.u32 %p, %left, 0;\n"                                                             \
    "@%p bra L_group;\n"                                                                      \
    "L_sums:\n"                                                                               \
    NVFP4_CARD_PLACE                                                                          \
    "cvt.u64.u32 %t64, %vector;\n"                                                            \
    "add.u64 %row, %row, %t64;\n"                                                             \
    "shl.b32 %t32, %quarter, 1;\n"                                                            \
    "cvt.u64.u32 %t64, %t32;\n"                                                               \
    "add.u64 %column, %column, %t64;\n"                                                       \
    "ld.param.u64 %out, [p_out];\n"                                                           \
    prepare                                                                                   \
    NVFP4_CARD_PAIRS(STORE)                                                                   \
    "L_end:\n"                                                                                \
    "ret;\n"                                                                                  \
    NVFP4_CARD_INTEGERS(0, 0)                                                                 \
    NVFP4_CARD_INTEGERS(0, 1)                                                                 \
    NVFP4_CARD_INTEGERS(1, 0)                                                                 \
    NVFP4_CARD_INTEGERS(1, 1)                                                                 \
    "}\n"

// The program is one string, and longer than the 4095 characters that the
// standard obliges a compiler to take in one.
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Woverlength-strings"

static const char nvfp4_card_ptx[] =
    ".version 8.8\n"
    ".target sm_120a\n"
    ".address_size 64\n"
    NVFP4_CARD_ENTRY("nvfp4_sums", "", "", NVFP4_CARD_STORE_SUM)
    NVFP4_CARD_ENTRY("nvfp4_product", ", .param .u64 p_exponent",
                     "ld.param.u64 %t64, [p_exponent];\n"
                     "cvt.u32.u64 %exponent, %t64;\n",
                     NVFP4_CARD_STORE_FLOAT);

#pragma GCC diagnostic pop

// The program for the cards of the SPIR-V kind.
//
// Such a card has no instruction for numbers of this format. What each of
// them has is the sum of the four products of the bytes of two words, and
// with that the program multiplies: twice an element is a byte, a block of
// sixteen elements is four words of such bytes, and what the two scales of
// a block come to is multiplied on afterwards. The card keeps a matrix in
// the records of the other kind of card, so a matrix takes the same memory
// on every card, and the same code puts it there and fetches it.
//
// The work. A block of the program multiplies some vectors of the one
// matrix with some of the other, group by group. For each group its
// threads first take the codes of all these vectors apart into bytes, in
// the memory that the block shares, each thread those of one vector or of
// half a vector. Then each thread adds up the products of a tile of its
// own, a few vectors of the one matrix with a few of the other, from the
// bytes that all of them left there. So a code is taken apart once for the
// many products that it is part of.
//
// The memory. A thread waits for memory, the shared memory too, longer
// than it computes: on the card that this was measured on, the load of a
// word took as long as four multiplications where the threads that run
// side by side load words that lie side by side, and as long as thirty
// where they do not. So the shared memory holds the same word of every
// vector in a row, and the vectors of a tile are not neighbours but lie as
// far apart as there are threads along their matrix: the threads beside
// each other then load words beside each other.
//
// The sums. The products of a block add up in a word, and so do the four
// blocks of a group, each times what its two scales come to, because the
// scales of a group lie within one exponent of each other. A group is
// added to the sum of its pair in 64 bits, shifted by the exponent that
// its scales share. Nothing is rounded anywhere, and the sum is the one
// that the processor computes.

// How a block shares out its work: the threads along each matrix, and the
// vectors of each that one thread multiplies.
struct nvfp4_code_shape {
    uint32_t along_a;
    uint32_t along_b;
    uint32_t tile_a;
    uint32_t tile_b;
};

enum : uint32_t {
    // The most vectors of a matrix in the tile of a thread.
    NVFP4_CODE_TILE = 8,
    // The words of codes that a vector has in a record, the words of bytes
    // that these are taken apart into, and of those the ones of a block.
    NVFP4_CODE_WORDS = NVFP4_CARD_ELEMENTS / 4,
    NVFP4_CODE_BYTES = NVFP4_GROUP / 4,
    NVFP4_CODE_BLOCK = NVFP4_BLOCK / 4,
    // The blocks of a group.
    NVFP4_CODE_BLOCKS = NVFP4_GROUP / NVFP4_BLOCK,
};

// What the program is written with: a word that is a constant, an
// operation on two values, and the operations on words that it is mostly
// made of.
//
// Each of these adds to the entry when it is called. The order in which a
// compiler computes what a call is given is its own, so no call below is
// given two values that are built on the spot: the second of them has a
// name and a line of its own. An entry is then the same words whatever
// compiled this file.
static uint32_t nvfp4_code_word(struct card_code *code, uint32_t value)
{
    return card_code_number(code, CARD_WORD, value);
}

static uint32_t nvfp4_code_two(struct card_code *code, enum card_op op, enum card_type type,
                               uint32_t a, uint32_t b)
{
    const uint32_t values[2] = {a, b};

    return card_code_do(code, op, type, values, 2);
}

static uint32_t nvfp4_code_and(struct card_code *code, uint32_t a, uint32_t b)
{
    return nvfp4_code_two(code, CARD_OP_BITWISE_AND, CARD_WORD, a, b);
}

static uint32_t nvfp4_code_or(struct card_code *code, uint32_t a, uint32_t b)
{
    return nvfp4_code_two(code, CARD_OP_BITWISE_OR, CARD_WORD, a, b);
}

static uint32_t nvfp4_code_add(struct card_code *code, uint32_t a, uint32_t b)
{
    return nvfp4_code_two(code, CARD_OP_I_ADD, CARD_WORD, a, b);
}

static uint32_t nvfp4_code_sub(struct card_code *code, uint32_t a, uint32_t b)
{
    return nvfp4_code_two(code, CARD_OP_I_SUB, CARD_WORD, a, b);
}

static uint32_t nvfp4_code_mul(struct card_code *code, uint32_t a, uint32_t b)
{
    return nvfp4_code_two(code, CARD_OP_I_MUL, CARD_WORD, a, b);
}

// A word times a constant, and shifted by one.
static uint32_t nvfp4_code_times(struct card_code *code, uint32_t a, uint32_t factor)
{
    return nvfp4_code_mul(code, a, nvfp4_code_word(code, factor));
}

static uint32_t nvfp4_code_left(struct card_code *code, uint32_t a, uint32_t bits)
{
    return nvfp4_code_two(code, CARD_OP_SHIFT_LEFT_LOGICAL, CARD_WORD, a,
                          nvfp4_code_word(code, bits));
}

static uint32_t nvfp4_code_right(struct card_code *code, uint32_t a, uint32_t bits)
{
    return nvfp4_code_two(code, CARD_OP_SHIFT_RIGHT_LOGICAL, CARD_WORD, a,
                          nvfp4_code_word(code, bits));
}

static uint32_t nvfp4_code_less(struct card_code *code, uint32_t a, uint32_t b)
{
    return nvfp4_code_two(code, CARD_OP_U_LESS_THAN, CARD_BOOL, a, b);
}

static uint32_t nvfp4_code_select(struct card_code *code, enum card_type type,
                                  uint32_t condition, uint32_t a, uint32_t b)
{
    const uint32_t values[3] = {condition, a, b};

    return card_code_do(code, CARD_OP_SELECT, type, values, 3);
}

// A word as a wide number, and the low word of a wide number.
static uint32_t nvfp4_code_wide(struct card_code *code, uint32_t word)
{
    return card_code_do(code, CARD_OP_U_CONVERT, CARD_WIDE, &word, 1);
}

static uint32_t nvfp4_code_low(struct card_code *code, uint32_t wide)
{
    return card_code_do(code, CARD_OP_U_CONVERT, CARD_WORD, &wide, 1);
}

// Eight codes, a word of a record, as two words of four bytes: twice the
// elements at the even places of the eight, and at the odd.
//
// A code is a sign above three bits, of which the upper two are an
// exponent and the lowest is a mantissa: twice the magnitude is the
// mantissa where the exponent is zero, and two more than the mantissa,
// doubled once less than the exponent says, elsewhere. All eight codes are
// taken apart at once, each in the four bits where it lies.
static void nvfp4_code_halves(struct card_code *code, uint32_t codes, uint32_t halves[2])
{
    const uint32_t ones = nvfp4_code_word(code, 0x11111111);
    const uint32_t bytes = nvfp4_code_word(code, 0x0f0f0f0f);
    const uint32_t mantissa = nvfp4_code_and(code, codes, ones);
    const uint32_t low = nvfp4_code_and(code, nvfp4_code_right(code, codes, 1), ones);
    const uint32_t high = nvfp4_code_and(code, nvfp4_code_right(code, codes, 2), ones);
    const uint32_t some = nvfp4_code_or(code, low, high);
    uint32_t twice = nvfp4_code_or(code, mantissa, nvfp4_code_left(code, some, 1));

    // Doubled where the exponent is two or three, and again where it is
    // three: a magnitude is added to itself where a mask of four bits is
    // set, and none outgrows its four bits.
    twice = nvfp4_code_add(code, twice,
                           nvfp4_code_and(code, twice, nvfp4_code_times(code, high, 15)));
    twice = nvfp4_code_add(
        code, twice,
        nvfp4_code_and(code, twice,
                       nvfp4_code_times(code, nvfp4_code_and(code, high, low), 15)));
    // The sign of what is not zero.
    const uint32_t nonzero = nvfp4_code_or(code, mantissa, some);
    const uint32_t minus = nvfp4_code_and(
        code, nvfp4_code_and(code, nvfp4_code_right(code, codes, 3), ones), nonzero);

    for (uint32_t half = 0; half < 2; half++) {
        const uint32_t value = nvfp4_code_and(code, nvfp4_code_right(code, twice, 4 * half),
                                              bytes);
        const uint32_t unit = nvfp4_code_word(code, 0x01010101);
        const uint32_t negative = nvfp4_code_and(code, nvfp4_code_right(code, minus, 4 * half),
                                                 unit);

        // A byte is negated by turning its bits over and adding one. No
        // byte that is negated is zero, so none carries into the next.
        halves[half] = nvfp4_code_add(
            code,
            nvfp4_code_two(code, CARD_OP_BITWISE_XOR, CARD_WORD, value,
                           nvfp4_code_times(code, negative, 255)),
            negative);
    }
}

// What the four scales of a group come to, a word of them from a record,
// as one word for each block: in its low byte the mantissa of the scale,
// doubled where its exponent is one above the lowest of the group, and
// zero for a scale of zero; above that byte the lowest exponent, less one.
// The scales of a group that are not zero lie within one exponent of each
// other, so a mantissa is doubled once at most.
static void nvfp4_code_factors(struct card_code *code, uint32_t scales,
                               uint32_t factors[NVFP4_CODE_BLOCKS])
{
    const uint32_t zero = nvfp4_code_word(code, 0);
    uint32_t scale[NVFP4_CODE_BLOCKS];
    uint32_t exponent[NVFP4_CODE_BLOCKS];
    uint32_t lowest = nvfp4_code_word(code, NVFP4_SCALE_MAX >> 3);
    const uint32_t byte = nvfp4_code_word(code, 255);
    const uint32_t one = nvfp4_code_word(code, 1);

    for (uint32_t block = 0; block < NVFP4_CODE_BLOCKS; block++) {
        scale[block] = nvfp4_code_and(code, nvfp4_code_right(code, scales, 8 * block), byte);
        const uint32_t field = nvfp4_code_right(code, scale[block], 3);

        // The exponent of a scale whose field is zero is one.
        exponent[block] = nvfp4_code_select(
            code, CARD_WORD, nvfp4_code_two(code, CARD_OP_I_EQUAL, CARD_BOOL, field, zero), one,
            field);
        const uint32_t counted = nvfp4_code_select(
            code, CARD_WORD,
            nvfp4_code_two(code, CARD_OP_I_EQUAL, CARD_BOOL, scale[block], zero), lowest,
            exponent[block]);

        lowest = nvfp4_code_select(code, CARD_WORD, nvfp4_code_less(code, counted, lowest),
                                   counted, lowest);
    }
    for (uint32_t block = 0; block < NVFP4_CODE_BLOCKS; block++) {
        const uint32_t field = nvfp4_code_right(code, scale[block], 3);
        // The mantissa has its highest bit where the field is not zero. A
        // scale of zero has neither, and its exponent, which is one, is
        // not below the lowest.
        const uint32_t empty = nvfp4_code_two(code, CARD_OP_I_EQUAL, CARD_BOOL, field, zero);
        const uint32_t highest = nvfp4_code_select(code, CARD_WORD, empty, zero,
                                                   nvfp4_code_word(code, 8));
        const uint32_t mantissa = nvfp4_code_or(
            code, nvfp4_code_and(code, scale[block], nvfp4_code_word(code, 7)), highest);
        const uint32_t above = nvfp4_code_select(
            code, CARD_WORD, nvfp4_code_less(code, lowest, exponent[block]), one, zero);
        const uint32_t shared = nvfp4_code_left(code, nvfp4_code_sub(code, lowest, one), 8);

        factors[block] = nvfp4_code_or(
            code,
            nvfp4_code_two(code, CARD_OP_SHIFT_LEFT_LOGICAL, CARD_WORD, mantissa, above),
            shared);
    }
}

// The bits of the float nearest to a sum, as nvfp4_nearest() finds them:
// the magnitude with its highest bit at the top of 64 bits, of which the
// upper 24 are the mantissa and the 40 below are dropped; up by one from
// more than half of the last place, and from half of it to an even
// mantissa. The mantissa is added to the exponent field with its highest
// bit, so `exponent` is the field of a sum whose highest bit is bit 63,
// less one.
static uint32_t nvfp4_code_nearest(struct card_code *code, uint32_t sum, uint32_t exponent)
{
    const uint32_t zero = nvfp4_code_word(code, 0);
    const uint32_t sign = nvfp4_code_two(code, CARD_OP_SHIFT_RIGHT_ARITHMETIC, CARD_WIDE, sum,
                                         nvfp4_code_word(code, 63));
    const uint32_t magnitude = nvfp4_code_two(
        code, CARD_OP_I_SUB, CARD_WIDE,
        nvfp4_code_two(code, CARD_OP_BITWISE_XOR, CARD_WIDE, sum, sign), sign);
    const uint32_t nothing = nvfp4_code_two(code, CARD_OP_I_EQUAL, CARD_BOOL, magnitude,
                                            card_code_number(code, CARD_WIDE, 0));
    // The highest bit is looked for in the upper word, and in the lower
    // one where the upper is zero.
    const uint32_t half = nvfp4_code_word(code, 32);
    const uint32_t upper = nvfp4_code_low(
        code, nvfp4_code_two(code, CARD_OP_SHIFT_RIGHT_LOGICAL, CARD_WIDE, magnitude, half));
    const uint32_t top_upper = nvfp4_code_add(code, card_code_top(code, upper), half);
    const uint32_t top_lower = card_code_top(code, nvfp4_code_low(code, magnitude));
    const uint32_t top = nvfp4_code_select(
        code, CARD_WORD, nvfp4_code_two(code, CARD_OP_I_EQUAL, CARD_BOOL, upper, zero),
        top_lower, top_upper);
    // No number is shifted by all its bits: a sum of zero is not shifted.
    const uint32_t up_by = nvfp4_code_select(
        code, CARD_WORD, nothing, zero, nvfp4_code_sub(code, nvfp4_code_word(code, 63), top));
    const uint32_t aligned = nvfp4_code_two(code, CARD_OP_SHIFT_LEFT_LOGICAL, CARD_WIDE,
                                            magnitude, up_by);
    const uint32_t mantissa = nvfp4_code_low(
        code, nvfp4_code_two(code, CARD_OP_SHIFT_RIGHT_LOGICAL, CARD_WIDE, aligned,
                             nvfp4_code_word(code, 40)));
    const uint32_t dropped = nvfp4_code_two(
        code, CARD_OP_BITWISE_AND, CARD_WIDE, aligned,
        card_code_number(code, CARD_WIDE, (UINT64_C(1) << 40) - 1));
    const uint32_t odd = nvfp4_code_wide(
        code, nvfp4_code_and(code, mantissa, nvfp4_code_word(code, 1)));
    const uint32_t middle = card_code_number(code, CARD_WIDE, UINT64_C(1) << 39);
    const uint32_t over = nvfp4_code_two(
        code, CARD_OP_U_GREATER_THAN, CARD_BOOL,
        nvfp4_code_two(code, CARD_OP_I_ADD, CARD_WIDE, dropped, odd), middle);
    const uint32_t up = nvfp4_code_select(code, CARD_WORD, over, nvfp4_code_word(code, 1), zero);
    const uint32_t field = nvfp4_code_left(code, nvfp4_code_sub(code, exponent, up_by), 23);
    const uint32_t highest = nvfp4_code_word(code, 0x80000000);
    const uint32_t minus = nvfp4_code_and(code, nvfp4_code_low(code, sign), highest);
    const uint32_t bits = nvfp4_code_or(
        code, nvfp4_code_add(code, nvfp4_code_add(code, field, mantissa), up), minus);

    return nvfp4_code_select(code, CARD_WORD, nothing, zero, bits);
}

// Builds an entry: the sums of a product, as integers or as floats.
//
// Its parameters are those of the entries in PTX: the addresses of the two
// matrices and of the results, the vectors of each matrix, the groups of a
// vector, the blocks along the second matrix, and for the floats the
// exponent field as nvfp4_code_nearest() takes it.
static void nvfp4_code_entry(struct card_code *code, struct nvfp4_code_shape shape, bool floats)
{
    const uint32_t threads = shape.along_a * shape.along_b;
    const uint32_t vectors_a = shape.along_a * shape.tile_a;
    const uint32_t vectors_b = shape.along_b * shape.tile_b;
    const uint32_t vectors = vectors_a + vectors_b;
    // The words of codes that one thread takes apart: all those of a
    // vector, or half of them, with two threads to a vector.
    const uint32_t each = vectors * NVFP4_CODE_WORDS / threads;

    assert(shape.tile_a <= NVFP4_CODE_TILE && shape.tile_b <= NVFP4_CODE_TILE);
    assert(each * threads == vectors * NVFP4_CODE_WORDS);
    assert(each == NVFP4_CODE_WORDS || each == NVFP4_CODE_WORDS / 2);

    // The shared memory. The bytes: word `word` of vector v of the block
    // is at word * vectors_a + v for the first matrix, and behind all
    // those at word * vectors_b + v for the second. What the scales come
    // to lies likewise, a word for each block.
    const uint32_t bytes = card_code_shared(code, vectors * NVFP4_CODE_BYTES);
    const uint32_t factors = card_code_shared(code, vectors * NVFP4_CODE_BLOCKS);
    const uint32_t zero = nvfp4_code_word(code, 0);
    const uint32_t at_a = card_code_parameter(code, 0);
    const uint32_t at_b = card_code_parameter(code, 1);
    const uint32_t at_out = card_code_parameter(code, 2);
    const uint32_t rows_a = nvfp4_code_low(code, card_code_parameter(code, 3));
    const uint32_t rows_b = nvfp4_code_low(code, card_code_parameter(code, 4));
    const uint32_t groups = nvfp4_code_low(code, card_code_parameter(code, 5));
    const uint32_t across = nvfp4_code_low(code, card_code_parameter(code, 6));
    const uint32_t exponent = floats ? nvfp4_code_low(code, card_code_parameter(code, 7)) : 0;
    const uint32_t thread = card_code_thread(code);
    const uint32_t block = card_code_block(code);
    // The first vectors of the block. The blocks are numbered along the
    // second matrix first. The number of a vector is a word, which
    // NVFP4_CARD_ROWS_MAX leaves room for up to the last one of a block.
    const uint32_t first_a = nvfp4_code_times(
        code, nvfp4_code_two(code, CARD_OP_U_DIV, CARD_WORD, block, across), vectors_a);
    const uint32_t first_b = nvfp4_code_times(
        code, nvfp4_code_two(code, CARD_OP_U_MOD, CARD_WORD, block, across), vectors_b);

    // What the thread takes apart: `each` words of one vector of the
    // block, the vectors of the first matrix before those of the second.
    const uint32_t place = nvfp4_code_two(code, CARD_OP_U_MOD, CARD_WORD, thread,
                                          nvfp4_code_word(code, vectors));
    const uint32_t part = nvfp4_code_two(code, CARD_OP_U_DIV, CARD_WORD, thread,
                                         nvfp4_code_word(code, vectors));
    const uint32_t of_a = nvfp4_code_less(code, place, nvfp4_code_word(code, vectors_a));
    const uint32_t mine = nvfp4_code_select(
        code, CARD_WORD, of_a, place,
        nvfp4_code_sub(code, place, nvfp4_code_word(code, vectors_a)));
    const uint32_t vector = nvfp4_code_add(
        code, nvfp4_code_select(code, CARD_WORD, of_a, first_a, first_b), mine);
    // A matrix has records for its vectors up to a multiple of those of a
    // record. A vector beyond them is one of zeros.
    const uint32_t whole = nvfp4_code_word(code, ~(uint32_t)(NVFP4_CARD_VECTORS - 1));
    const uint32_t rest = nvfp4_code_word(code, NVFP4_CARD_VECTORS - 1);
    const uint32_t kept = nvfp4_code_and(
        code,
        nvfp4_code_add(code, nvfp4_code_select(code, CARD_WORD, of_a, rows_a, rows_b), rest),
        whole);
    const uint32_t exists = nvfp4_code_less(code, vector, kept);
    // In a record, the codes of the thread and the scales of its vector;
    // and the record of the first group, from which the records of the
    // vector follow each other.
    const uint32_t within = nvfp4_code_and(code, vector, rest);
    const uint32_t codes_of = nvfp4_code_times(code, part, 4 * each);
    const uint32_t codes_at = nvfp4_code_wide(
        code,
        nvfp4_code_add(code, nvfp4_code_times(code, within, NVFP4_CARD_ELEMENTS), codes_of));
    const uint32_t elements = nvfp4_code_word(code, NVFP4_CARD_VECTORS * NVFP4_CARD_ELEMENTS);
    const uint32_t scales_at = nvfp4_code_wide(
        code, nvfp4_code_add(code, nvfp4_code_times(code, within, NVFP4_CARD_SCALES), elements));
    const uint32_t step = card_code_number(code, CARD_WIDE, NVFP4_CARD_RECORD);
    const uint32_t steps = nvfp4_code_wide(code, groups);
    const uint32_t records = nvfp4_code_two(
        code, CARD_OP_I_MUL, CARD_WIDE,
        nvfp4_code_two(code, CARD_OP_I_MUL, CARD_WIDE,
                       nvfp4_code_wide(code, nvfp4_code_right(code, vector, 5)), steps),
        step);
    const uint32_t record = card_code_variable(code, CARD_WIDE);

    card_code_set(code, record,
                  nvfp4_code_two(code, CARD_OP_I_ADD, CARD_WIDE,
                                 nvfp4_code_select(code, CARD_WIDE, of_a, at_a, at_b), records));
    // In the shared memory, where the thread leaves its bytes and what its
    // scales come to. The word at place p of a vector's codes is word
    // (p % 2) * 4 + p / 2 of the group, so it is of block (p % 2) * 2 +
    // p / 4, and of the two words of that block the one that p / 2 % 2
    // says. It becomes two words of bytes: the block has four.
    const uint32_t row_a = nvfp4_code_word(code, vectors_a);
    const uint32_t row_b = nvfp4_code_word(code, vectors_b);
    const uint32_t row = nvfp4_code_select(code, CARD_WORD, of_a, row_a, row_b);
    const uint32_t bytes_from = nvfp4_code_add(
        code,
        nvfp4_code_select(code, CARD_WORD, of_a, zero,
                          nvfp4_code_word(code, NVFP4_CODE_BYTES * vectors_a)),
        mine);
    const uint32_t factors_from = nvfp4_code_add(
        code,
        nvfp4_code_select(code, CARD_WORD, of_a, zero,
                          nvfp4_code_word(code, NVFP4_CODE_BLOCKS * vectors_a)),
        mine);
    uint32_t bytes_at[NVFP4_CODE_WORDS];
    uint32_t factors_at[NVFP4_CODE_BLOCKS];
    uint32_t factors_of[NVFP4_CODE_BLOCKS];

    for (uint32_t word = 0; word < each; word++) {
        // With two threads to a vector the second has the places from
        // four on.
        uint32_t to;

        if (each == NVFP4_CODE_WORDS) {
            to = nvfp4_code_word(code, (word % 2 * 2 + word / 4) * 4 + word / 2 % 2 * 2);
        } else {
            const uint32_t from = nvfp4_code_times(code, part, 4);

            to = nvfp4_code_add(code, nvfp4_code_word(code, word % 2 * 8 + word / 2 * 2), from);
        }
        bytes_at[word] = nvfp4_code_add(code, bytes_from, nvfp4_code_mul(code, to, row));
    }
    // A thread with a whole vector has the four blocks, and of two threads
    // to a vector the first has the blocks 0 and 2, the second 1 and 3.
    const uint32_t blocks = each / 2;

    for (uint32_t own = 0; own < blocks; own++) {
        const uint32_t of_block = each == NVFP4_CODE_WORDS
                                      ? nvfp4_code_word(code, own)
                                      : nvfp4_code_add(code, part, nvfp4_code_word(code, 2 * own));

        factors_at[own] = nvfp4_code_add(code, factors_from,
                                         nvfp4_code_mul(code, of_block, row));
    }

    // The tile of the thread, and its sums.
    const uint32_t tile_at_a = nvfp4_code_two(code, CARD_OP_U_DIV, CARD_WORD, thread,
                                              nvfp4_code_word(code, shape.along_b));
    const uint32_t tile_at_b = nvfp4_code_two(code, CARD_OP_U_MOD, CARD_WORD, thread,
                                              nvfp4_code_word(code, shape.along_b));
    uint32_t tile_a[NVFP4_CODE_TILE];
    uint32_t tile_b[NVFP4_CODE_TILE];
    uint32_t sums[NVFP4_CODE_TILE][NVFP4_CODE_TILE];

    for (uint32_t i = 0; i < shape.tile_a; i++) {
        tile_a[i] = nvfp4_code_add(code, tile_at_a, nvfp4_code_word(code, i * shape.along_a));
    }
    for (uint32_t j = 0; j < shape.tile_b; j++) {
        tile_b[j] = nvfp4_code_add(code, tile_at_b, nvfp4_code_word(code, j * shape.along_b));
    }
    for (uint32_t i = 0; i < shape.tile_a; i++) {
        for (uint32_t j = 0; j < shape.tile_b; j++) {
            sums[i][j] = card_code_variable(code, CARD_WIDE);
            card_code_set(code, sums[i][j], card_code_number(code, CARD_WIDE, 0));
        }
    }

    // The zeros of a vector that the matrix has no record of, once for all
    // groups.
    card_code_if(code, card_code_do(code, CARD_OP_LOGICAL_NOT, CARD_BOOL, &exists, 1));
    for (uint32_t word = 0; word < each; word++) {
        card_code_shared_store(code, bytes, bytes_at[word], zero);
        card_code_shared_store(code, bytes, nvfp4_code_add(code, bytes_at[word], row), zero);
    }
    for (uint32_t own = 0; own < blocks; own++) {
        card_code_shared_store(code, factors, factors_at[own], zero);
    }
    card_code_end(code);

    const uint32_t group = card_code_variable(code, CARD_WORD);

    card_code_set(code, group, zero);
    card_code_loop(code);
    card_code_while(code, nvfp4_code_less(code, card_code_get(code, CARD_WORD, group), groups));

    // The codes and the scales of the group, taken apart.
    card_code_if(code, exists);
    const uint32_t here = card_code_get(code, CARD_WIDE, record);
    const uint32_t codes = nvfp4_code_two(code, CARD_OP_I_ADD, CARD_WIDE, here, codes_at);

    nvfp4_code_factors(
        code,
        card_code_load(code, CARD_WORD,
                       nvfp4_code_two(code, CARD_OP_I_ADD, CARD_WIDE, here, scales_at), zero),
        factors_of);
    for (uint32_t own = 0; own < blocks; own++) {
        const uint32_t factor = each == NVFP4_CODE_WORDS
                                    ? factors_of[own]
                                    : nvfp4_code_select(
                                          code, CARD_WORD,
                                          nvfp4_code_two(code, CARD_OP_I_EQUAL, CARD_BOOL, part,
                                                         zero),
                                          factors_of[2 * own], factors_of[2 * own + 1]);

        card_code_shared_store(code, factors, factors_at[own], factor);
    }
    for (uint32_t word = 0; word < each; word++) {
        uint32_t halves[2];

        nvfp4_code_halves(
            code, card_code_load(code, CARD_WORD, codes, nvfp4_code_word(code, word)), halves);
        card_code_shared_store(code, bytes, bytes_at[word], halves[0]);
        card_code_shared_store(code, bytes, nvfp4_code_add(code, bytes_at[word], row),
                               halves[1]);
    }
    card_code_end(code);
    card_code_barrier(code);

    // The products of the tile over the group, block by block.
    uint32_t totals[NVFP4_CODE_TILE][NVFP4_CODE_TILE];
    uint32_t up_a[NVFP4_CODE_TILE];
    uint32_t up_b[NVFP4_CODE_TILE];

    for (uint32_t of_block = 0; of_block < NVFP4_CODE_BLOCKS; of_block++) {
        uint32_t dots[NVFP4_CODE_TILE][NVFP4_CODE_TILE];
        uint32_t factor_a[NVFP4_CODE_TILE];
        uint32_t factor_b[NVFP4_CODE_TILE];

        for (uint32_t word = 0; word < NVFP4_CODE_BLOCK; word++) {
            const uint32_t which = NVFP4_CODE_BLOCK * of_block + word;
            uint32_t word_a[NVFP4_CODE_TILE];
            uint32_t word_b[NVFP4_CODE_TILE];

            for (uint32_t i = 0; i < shape.tile_a; i++) {
                word_a[i] = card_code_shared_load(
                    code, bytes,
                    nvfp4_code_add(code, tile_a[i], nvfp4_code_word(code, which * vectors_a)));
            }
            for (uint32_t j = 0; j < shape.tile_b; j++) {
                word_b[j] = card_code_shared_load(
                    code, bytes,
                    nvfp4_code_add(code, tile_b[j],
                                   nvfp4_code_word(code, NVFP4_CODE_BYTES * vectors_a +
                                                             which * vectors_b)));
            }
            for (uint32_t i = 0; i < shape.tile_a; i++) {
                for (uint32_t j = 0; j < shape.tile_b; j++) {
                    const uint32_t dot = card_code_dot(code, word_a[i], word_b[j]);

                    dots[i][j] = word == 0 ? dot : nvfp4_code_add(code, dots[i][j], dot);
                }
            }
        }
        for (uint32_t i = 0; i < shape.tile_a; i++) {
            const uint32_t factor = card_code_shared_load(
                code, factors,
                nvfp4_code_add(code, tile_a[i], nvfp4_code_word(code, of_block * vectors_a)));

            factor_a[i] = nvfp4_code_and(code, factor, nvfp4_code_word(code, 255));
            if (of_block == 0) {
                up_a[i] = nvfp4_code_right(code, factor, 8);
            }
        }
        for (uint32_t j = 0; j < shape.tile_b; j++) {
            const uint32_t factor = card_code_shared_load(
                code, factors,
                nvfp4_code_add(code, tile_b[j],
                               nvfp4_code_word(code, NVFP4_CODE_BLOCKS * vectors_a +
                                                         of_block * vectors_b)));

            factor_b[j] = nvfp4_code_and(code, factor, nvfp4_code_word(code, 255));
            if (of_block == 0) {
                up_b[j] = nvfp4_code_right(code, factor, 8);
            }
        }
        for (uint32_t i = 0; i < shape.tile_a; i++) {
            for (uint32_t j = 0; j < shape.tile_b; j++) {
                const uint32_t scaled = nvfp4_code_mul(
                    code, dots[i][j], nvfp4_code_mul(code, factor_a[i], factor_b[j]));

                totals[i][j] = of_block == 0 ? scaled
                                             : nvfp4_code_add(code, totals[i][j], scaled);
            }
        }
    }
    for (uint32_t i = 0; i < shape.tile_a; i++) {
        for (uint32_t j = 0; j < shape.tile_b; j++) {
            // The total of a group has a sign, and keeps it on its way to
            // 64 bits.
            const uint32_t up = nvfp4_code_add(code, up_a[i], up_b[j]);
            const uint32_t total = nvfp4_code_two(
                code, CARD_OP_SHIFT_LEFT_LOGICAL, CARD_WIDE,
                card_code_do(code, CARD_OP_S_CONVERT, CARD_WIDE, &totals[i][j], 1), up);

            card_code_set(code, sums[i][j],
                          nvfp4_code_two(code, CARD_OP_I_ADD, CARD_WIDE,
                                         card_code_get(code, CARD_WIDE, sums[i][j]), total));
        }
    }
    // No thread writes the bytes of the next group while another reads
    // those of this one.
    card_code_barrier(code);
    const uint32_t one = nvfp4_code_word(code, 1);

    card_code_set(code, group, nvfp4_code_add(code, card_code_get(code, CARD_WORD, group), one));
    card_code_set(code, record,
                  nvfp4_code_two(code, CARD_OP_I_ADD, CARD_WIDE,
                                 card_code_get(code, CARD_WIDE, record), step));
    card_code_end(code);

    // The sums of the pairs that the two matrices have.
    for (uint32_t i = 0; i < shape.tile_a; i++) {
        for (uint32_t j = 0; j < shape.tile_b; j++) {
            const uint32_t down = nvfp4_code_add(code, first_a, tile_a[i]);
            const uint32_t along = nvfp4_code_add(code, first_b, tile_b[j]);
            const uint32_t column = nvfp4_code_wide(code, along);
            const uint32_t columns = nvfp4_code_wide(code, rows_b);
            const uint32_t index = nvfp4_code_two(
                code, CARD_OP_I_ADD, CARD_WIDE,
                nvfp4_code_two(code, CARD_OP_I_MUL, CARD_WIDE, nvfp4_code_wide(code, down),
                               columns),
                column);
            const uint32_t has_b = nvfp4_code_less(code, along, rows_b);

            card_code_if(code,
                         nvfp4_code_two(code, CARD_OP_LOGICAL_AND, CARD_BOOL,
                                        nvfp4_code_less(code, down, rows_a), has_b));
            const uint32_t sum = card_code_get(code, CARD_WIDE, sums[i][j]);

            if (floats) {
                card_code_store(code, CARD_WORD, at_out, index,
                                nvfp4_code_nearest(code, sum, exponent));
            } else {
                card_code_store(code, CARD_WIDE, at_out, index, sum);
            }
            card_code_end(code);
        }
    }
}

// The two shapes that the program is built in. Either makes a block of 64
// vectors of each matrix: the one of 128 threads with tiles of four
// vectors by eight, the other of 256 threads with tiles of four by four.
//
// A thread with the larger tile loads fewer words for each of its
// products, and keeps twice the sums. Which of the two weighs more is up
// to the card. Measured on two cards of NVIDIA, the larger tile is the
// faster by a sixth; on one of Intel, the smaller by a half. So the cards
// of NVIDIA get the larger, and those of every other maker the smaller,
// which costs a card less where it is the wrong one. A card whose blocks
// have no room for 256 threads gets the larger as well: every card has
// room for 128.
static const struct nvfp4_code_shape nvfp4_code_shapes[2] = {{16, 8, 4, 8}, {16, 16, 4, 4}};

static const struct nvfp4_code_shape *nvfp4_code_shape(const struct card *card)
{
    const struct nvfp4_code_shape *const smaller = &nvfp4_code_shapes[1];

    return card->maker == CARD_NVIDIA || card->threads < smaller->along_a * smaller->along_b
               ? &nvfp4_code_shapes[0]
               : smaller;
}

static void nvfp4_card_build(struct card_code *code, const char *entry, size_t threads)
{
    const bool floats = strcmp(entry, "nvfp4_product") == 0;
    const struct nvfp4_code_shape *shape = &nvfp4_code_shapes[0];

    if (threads != shape->along_a * shape->along_b) {
        shape = &nvfp4_code_shapes[1];
    }
    assert(floats || strcmp(entry, "nvfp4_sums") == 0);
    assert(threads == shape->along_a * shape->along_b);
    nvfp4_code_entry(code, *shape, floats);
}

static const struct card_program nvfp4_card_program = {
    .ptx = nvfp4_card_ptx,
    .spirv = nvfp4_card_build,
};

// Where word `word` of the eight of a vector's elements lies among them in
// a record.
static inline size_t nvfp4_card_word(size_t word)
{
    return 8 * (word % 4) + 4 * (word / 4);
}

// The records that a matrix has on a card.
static inline size_t nvfp4_card_records(size_t rows, size_t length)
{
    return (rows + NVFP4_CARD_VECTORS - 1) / NVFP4_CARD_VECTORS * (length / NVFP4_GROUP);
}

// The parts of a record that are a vector's: the elements of the vector
// that is `vector` of the record, and its scales.
static inline size_t nvfp4_card_elements(size_t vector)
{
    return vector * NVFP4_CARD_ELEMENTS;
}

static inline size_t nvfp4_card_scales(size_t vector)
{
    return NVFP4_CARD_VECTORS * NVFP4_CARD_ELEMENTS + vector * NVFP4_CARD_SCALES;
}

bool nvfp4_card_put(struct card *card, struct nvfp4_card *to, const struct nvfp4 *matrix)
{
    uint8_t records[NVFP4_CARD_RECORDS * NVFP4_CARD_RECORD];
    const size_t groups = matrix->length / NVFP4_GROUP;
    const size_t count = nvfp4_card_records(matrix->rows, matrix->length);

    assert(nvfp4_valid(matrix));
    assert(to->memory.bytes >= nvfp4_card_bytes(matrix->rows, matrix->length));
    for (size_t first = 0; first < count; first += NVFP4_CARD_RECORDS) {
        const size_t some = count - first < NVFP4_CARD_RECORDS ? count - first
                                                                : NVFP4_CARD_RECORDS;

        // The vectors that the matrix has not are left as zeros.
        memset(records, 0, some * NVFP4_CARD_RECORD);
        for (size_t i = 0; i < some; i++) {
            uint8_t *const record = records + i * NVFP4_CARD_RECORD;
            const size_t row = (first + i) / groups * NVFP4_CARD_VECTORS;
            const size_t group = (first + i) % groups;

            for (size_t v = 0; v < NVFP4_CARD_VECTORS && row + v < matrix->rows; v++) {
                const uint8_t *const elements = matrix->elements +
                                                nvfp4_elements_bytes(row + v, matrix->length) +
                                                group * NVFP4_CARD_ELEMENTS;
                const uint8_t *const scales = matrix->scales +
                                              nvfp4_scales_bytes(row + v, matrix->length) +
                                              group * NVFP4_CARD_SCALES;

                for (size_t word = 0; word < NVFP4_CARD_ELEMENTS / 4; word++) {
                    memcpy(record + nvfp4_card_elements(v) + nvfp4_card_word(word),
                           elements + 4 * word, 4);
                }
                memcpy(record + nvfp4_card_scales(v), scales, NVFP4_CARD_SCALES);
            }
        }
        if (!card_write(card, card_part(to->memory, first * NVFP4_CARD_RECORD,
                                        some * NVFP4_CARD_RECORD),
                        records, some * NVFP4_CARD_RECORD)) {
            return false;
        }
    }
    // A matrix without records is on a card as soon as the card is good.
    if (card->failure != 0) {
        return false;
    }
    to->rows = matrix->rows;
    to->length = matrix->length;
    to->exponent = matrix->exponent;
    return true;
}

bool nvfp4_card_get(struct card *card, struct nvfp4 *matrix, const struct nvfp4_card *from)
{
    uint8_t records[NVFP4_CARD_RECORDS * NVFP4_CARD_RECORD];
    const size_t groups = from->length / NVFP4_GROUP;
    const size_t count = nvfp4_card_records(from->rows, from->length);

    assert(matrix->rows == from->rows && matrix->length == from->length);
    for (size_t first = 0; first < count; first += NVFP4_CARD_RECORDS) {
        const size_t some = count - first < NVFP4_CARD_RECORDS ? count - first
                                                                : NVFP4_CARD_RECORDS;

        if (!card_read(card, records,
                       card_part(from->memory, first * NVFP4_CARD_RECORD,
                                 some * NVFP4_CARD_RECORD),
                       some * NVFP4_CARD_RECORD)) {
            return false;
        }
        for (size_t i = 0; i < some; i++) {
            const uint8_t *const record = records + i * NVFP4_CARD_RECORD;
            const size_t row = (first + i) / groups * NVFP4_CARD_VECTORS;
            const size_t group = (first + i) % groups;

            for (size_t v = 0; v < NVFP4_CARD_VECTORS && row + v < matrix->rows; v++) {
                uint8_t *const elements = matrix->elements +
                                          nvfp4_elements_bytes(row + v, matrix->length) +
                                          group * NVFP4_CARD_ELEMENTS;
                uint8_t *const scales = matrix->scales +
                                        nvfp4_scales_bytes(row + v, matrix->length) +
                                        group * NVFP4_CARD_SCALES;

                for (size_t word = 0; word < NVFP4_CARD_ELEMENTS / 4; word++) {
                    memcpy(elements + 4 * word,
                           record + nvfp4_card_elements(v) + nvfp4_card_word(word), 4);
                }
                memcpy(scales, record + nvfp4_card_scales(v), NVFP4_CARD_SCALES);
            }
        }
    }
    if (card->failure != 0) {
        return false;
    }
    matrix->exponent = from->exponent;
    return true;
}

// Starts an entry of the program on two matrices. On a card of the PTX
// kind there is a warp for every tile, in blocks of two tiles by two. On
// one of the SPIR-V kind a block has the vectors that its shape says.
// `bytes` is what a sum takes where the entry stores it.
static bool nvfp4_card_multiply(struct card *card, const char *entry, size_t parameters,
                                struct card_memory out, size_t bytes,
                                const struct nvfp4_card *a, const struct nvfp4_card *b)
{
    assert(a->length == b->length);
    assert(a->rows <= NVFP4_CARD_ROWS_MAX && b->rows <= NVFP4_CARD_ROWS_MAX);
    assert(a->memory.bytes >= nvfp4_card_bytes(a->rows, a->length));
    assert(b->memory.bytes >= nvfp4_card_bytes(b->rows, b->length));
    assert(out.address % bytes == 0);
    // A product without sums has nothing to start, and the card takes no
    // run without blocks.
    if (a->rows == 0 || b->rows == 0) {
        return card->failure == 0;
    }
    assert(a->rows <= out.bytes / bytes / b->rows);
    const struct nvfp4_code_shape *const shape = card->kind == CARD_SPIRV ? nvfp4_code_shape(card)
                                                                          : nullptr;
    const size_t block_a = shape != nullptr ? shape->along_a * shape->tile_a
                                            : NVFP4_CARD_BLOCK * NVFP4_CARD_TILE_A;
    const size_t block_b = shape != nullptr ? shape->along_b * shape->tile_b
                                            : NVFP4_CARD_BLOCK * NVFP4_CARD_TILE_B;
    const size_t threads = shape != nullptr ? shape->along_a * shape->along_b
                                            : NVFP4_CARD_THREADS;
    const size_t down = (a->rows + block_a - 1) / block_a;
    const size_t across = (b->rows + block_b - 1) / block_b;

    assert(down <= CARD_BLOCKS / across);
    const uint64_t values[] = {
        a->memory.address,
        b->memory.address,
        out.address,
        a->rows,
        b->rows,
        a->length / NVFP4_GROUP,
        across,
        // The exponent field of the float of a sum whose highest bit is
        // bit 63, less one: the field of a float is its exponent and 127.
        (uint64_t)(a->exponent + b->exponent + NVFP4_SUM_EXPONENT + 127 + 63 - 1),
    };

    return card_run(card, &nvfp4_card_program, entry, down * across, threads, values, parameters);
}

bool nvfp4_card_sums(struct card *card, struct card_memory sums, const struct nvfp4_card *a,
                     const struct nvfp4_card *b)
{
    return nvfp4_card_multiply(card, "nvfp4_sums", 7, sums, sizeof(int64_t), a, b);
}

bool nvfp4_card_product(struct card *card, struct card_memory product,
                        const struct nvfp4_card *a, const struct nvfp4_card *b)
{
    return nvfp4_card_multiply(card, "nvfp4_product", 8, product, sizeof(float), a, b);
}
