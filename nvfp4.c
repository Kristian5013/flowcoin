// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "nvfp4.h"

#include "cpu.h"

#include <assert.h>
#include <stdbit.h>
#include <string.h>

#if defined(CPU_X86_64)
#include <immintrin.h>
#endif

// Every implementation of the module is in this file: the portable code,
// which is the definition of every result, and then the same functions for
// AVX2. All of it is integer arithmetic: a float is taken apart into its
// bits and put together from them, and no operation on floats is left to
// the processor, whose rounding mode and whose treatment of tiny numbers a
// caller may have changed. The public functions at the end pick a back end
// by the processor features in use.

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
