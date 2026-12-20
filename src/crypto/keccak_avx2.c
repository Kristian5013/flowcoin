#include "crypto/keccak.h"

#include <string.h>

/* Batch SHAKE backend.
 *
 * On x86-64 with AVX2, four independent messages are hashed in parallel:
 * lane j of state vector a[i] holds the same Keccak lane i of message j,
 * so one permutation serves all four streams. Groups that do not fill
 * four fall back to the scalar fc_shake128 / fc_shake256. Results are
 * byte-identical to the scalar path. On other targets, or without AVX2,
 * every message uses the scalar path. */

static fc_status validate_batch(const uint8_t *const inputs[],
                                size_t input_len, uint8_t *const outputs[],
                                size_t output_len, size_t count)
{
    size_t i;

    if (count == 0U || inputs == NULL || outputs == NULL) {
        return FC_ERROR_INVALID_ARGUMENT;
    }
    for (i = 0; i < count; ++i) {
        if ((inputs[i] == NULL && input_len != 0U) ||
            (outputs[i] == NULL && output_len != 0U)) {
            return FC_ERROR_INVALID_ARGUMENT;
        }
    }
    return FC_OK;
}

static fc_status batch_scalar_loop(fc_status (*single)(const uint8_t *, size_t,
                                                       uint8_t *, size_t),
                                   const uint8_t *const inputs[], size_t input_len,
                                   uint8_t *const outputs[], size_t output_len,
                                   size_t first, size_t count)
{
    size_t i;

    for (i = first; i < count; ++i) {
        fc_status status = single(inputs[i], input_len, outputs[i], output_len);
        if (status != FC_OK) {
            return status;
        }
    }
    return FC_OK;
}

#if defined(__x86_64__) && defined(__AVX2__)

#include <immintrin.h>

static uint64_t load64_le(const uint8_t *p)
{
    uint64_t value = 0;
    unsigned int i;

    for (i = 0; i < 8U; ++i) {
        value |= (uint64_t)p[i] << (8U * i);
    }
    return value;
}

static void store64_le(uint8_t *p, uint64_t value)
{
    unsigned int i;

    for (i = 0; i < 8U; ++i) {
        p[i] = (uint8_t)((value >> (8U * i)) & 0xffU);
    }
}

static inline __m256i rotl_vec(__m256i value, unsigned int shift)
{
    __m256i shift_vec;

    if (shift == 0U) {
        return value;
    }
    shift_vec = _mm256_set1_epi64x((long long)shift);
    return _mm256_or_si256(_mm256_sllv_epi64(value, shift_vec),
                           _mm256_srlv_epi64(
                               value,
                               _mm256_set1_epi64x((long long)(64U - shift))));
}

static const unsigned int KECCAK_RHO[5][5] = {
    {0, 36, 3, 41, 18},
    {1, 44, 10, 45, 2},
    {62, 6, 43, 15, 61},
    {28, 55, 25, 21, 56},
    {27, 20, 39, 8, 14}
};

static const uint64_t KECCAK_RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL,
    0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL,
    0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL,
    0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL,
    0x0000000080000001ULL, 0x8000000080008008ULL
};

static void keccak_f1600_avx2(__m256i a[25])
{
    unsigned int round;
    unsigned int x;
    unsigned int y;

    for (round = 0; round < 24U; ++round) {
        __m256i column[5];
        __m256i delta[5];
        __m256i next[25];

        /* Theta */
        for (x = 0; x < 5U; ++x) {
            column[x] = _mm256_xor_si256(
                _mm256_xor_si256(a[x], a[x + 5U]),
                _mm256_xor_si256(_mm256_xor_si256(a[x + 10U], a[x + 15U]),
                                 a[x + 20U]));
        }
        for (x = 0; x < 5U; ++x) {
            delta[x] = _mm256_xor_si256(column[(x + 4U) % 5U],
                                        rotl_vec(column[(x + 1U) % 5U], 1U));
        }
        for (y = 0; y < 5U; ++y) {
            for (x = 0; x < 5U; ++x) {
                a[x + 5U * y] = _mm256_xor_si256(a[x + 5U * y], delta[x]);
            }
        }

        /* Rho and Pi */
        for (y = 0; y < 5U; ++y) {
            for (x = 0; x < 5U; ++x) {
                next[y + 5U * ((2U * x + 3U * y) % 5U)] =
                    rotl_vec(a[x + 5U * y], KECCAK_RHO[x][y]);
            }
        }

        /* Chi, complementing form: a ^ c ^ (b & c) */
        for (y = 0; y < 5U; ++y) {
            for (x = 0; x < 5U; ++x) {
                __m256i b = next[((x + 1U) % 5U) + 5U * y];
                __m256i c = next[((x + 2U) % 5U) + 5U * y];
                a[x + 5U * y] = _mm256_xor_si256(
                    _mm256_xor_si256(next[x + 5U * y], c),
                    _mm256_and_si256(b, c));
            }
        }

        /* Iota */
        a[0] = _mm256_xor_si256(a[0], _mm256_set1_epi64x((long long)KECCAK_RC[round]));
    }
}

static void extract_lane(__m256i value, int index, uint8_t *out, size_t copy_n)
{
    uint8_t tmp[8];

    switch (index) {
    case 0:
        store64_le(tmp, (uint64_t)_mm256_extract_epi64(value, 0));
        break;
    case 1:
        store64_le(tmp, (uint64_t)_mm256_extract_epi64(value, 1));
        break;
    case 2:
        store64_le(tmp, (uint64_t)_mm256_extract_epi64(value, 2));
        break;
    default:
        store64_le(tmp, (uint64_t)_mm256_extract_epi64(value, 3));
        break;
    }
    memcpy(out, tmp, copy_n);
}

static void avx2_run(size_t rate, const uint8_t *inputs[4], size_t input_len,
                     uint8_t *outputs[4], size_t output_len)
{
    __m256i a[25];
    size_t lanes = rate / sizeof(uint64_t);
    size_t offset = 0;
    size_t lane;
    size_t produced = 0;
    unsigned int stream;

    for (lane = 0; lane < 25U; ++lane) {
        a[lane] = _mm256_setzero_si256();
    }

    while (input_len - offset >= rate) {
        for (lane = 0; lane < lanes; ++lane) {
            a[lane] = _mm256_xor_si256(
                a[lane],
                _mm256_set_epi64x((long long)load64_le(inputs[3] + offset + lane * 8U),
                                  (long long)load64_le(inputs[2] + offset + lane * 8U),
                                  (long long)load64_le(inputs[1] + offset + lane * 8U),
                                  (long long)load64_le(inputs[0] + offset + lane * 8U)));
        }
        keccak_f1600_avx2(a);
        offset += rate;
    }

    {
        uint8_t blocks[4][168];
        size_t tail = input_len - offset;

        memset(blocks, 0, sizeof(blocks));
        for (stream = 0; stream < 4U; ++stream) {
            if (tail != 0U) {
                memcpy(blocks[stream], inputs[stream] + offset, tail);
            }
            blocks[stream][tail] = 0x1FU;
            blocks[stream][rate - 1U] |= 0x80U;
        }
        for (lane = 0; lane < lanes; ++lane) {
            a[lane] = _mm256_xor_si256(
                a[lane],
                _mm256_set_epi64x((long long)load64_le(blocks[3] + lane * 8U),
                                  (long long)load64_le(blocks[2] + lane * 8U),
                                  (long long)load64_le(blocks[1] + lane * 8U),
                                  (long long)load64_le(blocks[0] + lane * 8U)));
        }
        keccak_f1600_avx2(a);
    }

    while (produced < output_len) {
        size_t take = output_len - produced;

        if (take > rate) {
            take = rate;
        }
        for (lane = 0; lane < lanes; ++lane) {
            size_t remaining_in_take;
            size_t copy_n;

            if (lane * sizeof(uint64_t) >= take) {
                break;
            }
            remaining_in_take = take - lane * sizeof(uint64_t);
            copy_n = remaining_in_take >= sizeof(uint64_t)
                         ? sizeof(uint64_t)
                         : remaining_in_take;
            for (stream = 0; stream < 4U; ++stream) {
                extract_lane(a[lane], (int)stream,
                             outputs[stream] + produced + lane * sizeof(uint64_t),
                             copy_n);
            }
        }
        produced += take;
        if (produced < output_len) {
            keccak_f1600_avx2(a);
        }
    }
}

static int cpu_has_avx2(void)
{
    return __builtin_cpu_supports("avx2");
}

fc_status fc_shake128_batch(const uint8_t *const inputs[], size_t input_len,
                            uint8_t *const outputs[], size_t output_len,
                            size_t count)
{
    size_t first;

    if (validate_batch(inputs, input_len, outputs, output_len, count) != FC_OK) {
        return FC_ERROR_INVALID_ARGUMENT;
    }
    if (!cpu_has_avx2()) {
        return batch_scalar_loop(fc_shake128, inputs, input_len, outputs,
                                 output_len, 0U, count);
    }
    first = 0;
    while (first + 4U <= count) {
        const uint8_t *group_inputs[4];
        uint8_t *group_outputs[4];
        unsigned int stream;

        for (stream = 0; stream < 4U; ++stream) {
            group_inputs[stream] = inputs[first + stream];
            group_outputs[stream] = outputs[first + stream];
        }
        avx2_run(168U, group_inputs, input_len, group_outputs, output_len);
        first += 4U;
    }
    return batch_scalar_loop(fc_shake128, inputs, input_len, outputs,
                             output_len, first, count);
}

fc_status fc_shake256_batch(const uint8_t *const inputs[], size_t input_len,
                            uint8_t *const outputs[], size_t output_len,
                            size_t count)
{
    size_t first;

    if (validate_batch(inputs, input_len, outputs, output_len, count) != FC_OK) {
        return FC_ERROR_INVALID_ARGUMENT;
    }
    if (!cpu_has_avx2()) {
        return batch_scalar_loop(fc_shake256, inputs, input_len, outputs,
                                 output_len, 0U, count);
    }
    first = 0;
    while (first + 4U <= count) {
        const uint8_t *group_inputs[4];
        uint8_t *group_outputs[4];
        unsigned int stream;

        for (stream = 0; stream < 4U; ++stream) {
            group_inputs[stream] = inputs[first + stream];
            group_outputs[stream] = outputs[first + stream];
        }
        avx2_run(136U, group_inputs, input_len, group_outputs, output_len);
        first += 4U;
    }
    return batch_scalar_loop(fc_shake256, inputs, input_len, outputs,
                             output_len, first, count);
}

#else

fc_status fc_shake128_batch(const uint8_t *const inputs[], size_t input_len,
                            uint8_t *const outputs[], size_t output_len,
                            size_t count)
{
    if (validate_batch(inputs, input_len, outputs, output_len, count) != FC_OK) {
        return FC_ERROR_INVALID_ARGUMENT;
    }
    return batch_scalar_loop(fc_shake128, inputs, input_len, outputs,
                             output_len, 0U, count);
}

fc_status fc_shake256_batch(const uint8_t *const inputs[], size_t input_len,
                            uint8_t *const outputs[], size_t output_len,
                            size_t count)
{
    if (validate_batch(inputs, input_len, outputs, output_len, count) != FC_OK) {
        return FC_ERROR_INVALID_ARGUMENT;
    }
    return batch_scalar_loop(fc_shake256, inputs, input_len, outputs,
                             output_len, 0U, count);
}

#endif
