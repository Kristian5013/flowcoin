#include "crypto/keccak.h"

#include <string.h>

/* Keccak-f[1600] permutation and the SHAKE sponge, implemented from
 * FIPS 202 in scalar form: the state is 25 uint64_t lanes indexed as
 * state[x + 5*y], x,y in [0,5), and absorbing/squeezing moves whole
 * 64-bit lanes. No SIMD, no bit-sliced or byte-array state. */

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

/* Rho rotation offsets, indexed [x][y]. */
static const uint8_t KECCAK_RHO[5][5] = {
    {0, 36, 3, 41, 18},
    {1, 44, 10, 45, 2},
    {62, 6, 43, 15, 61},
    {28, 55, 25, 21, 56},
    {27, 20, 39, 8, 14}
};

static uint64_t rotl64(uint64_t value, unsigned int shift)
{
    if (shift == 0U) {
        return value;
    }
    return (value << shift) | (value >> (64U - shift));
}

static void keccak_f1600(uint64_t state[25])
{
    uint64_t column[5];
    uint64_t delta[5];
    uint64_t next[25];
    unsigned int round;
    unsigned int x;
    unsigned int y;

    for (round = 0; round < 24U; ++round) {
        /* Theta */
        for (x = 0; x < 5U; ++x) {
            column[x] = state[x] ^ state[x + 5U] ^ state[x + 10U] ^
                        state[x + 15U] ^ state[x + 20U];
        }
        for (x = 0; x < 5U; ++x) {
            delta[x] = column[(x + 4U) % 5U] ^ rotl64(column[(x + 1U) % 5U], 1U);
        }
        for (y = 0; y < 5U; ++y) {
            for (x = 0; x < 5U; ++x) {
                state[x + 5U * y] ^= delta[x];
            }
        }

        /* Rho and Pi */
        for (y = 0; y < 5U; ++y) {
            for (x = 0; x < 5U; ++x) {
                next[y + 5U * ((2U * x + 3U * y) % 5U)] =
                    rotl64(state[x + 5U * y], KECCAK_RHO[x][y]);
            }
        }

        /* Chi */
        for (y = 0; y < 5U; ++y) {
            for (x = 0; x < 5U; ++x) {
                state[x + 5U * y] =
                    next[x + 5U * y] ^
                    ((~next[((x + 1U) % 5U) + 5U * y]) &
                     next[((x + 2U) % 5U) + 5U * y]);
            }
        }

        /* Iota */
        state[0] ^= KECCAK_RC[round];
    }
}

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

static void xor_block(uint64_t state[25], const uint8_t *block, size_t rate)
{
    size_t lane;

    for (lane = 0; lane < rate / sizeof(uint64_t); ++lane) {
        state[lane] ^= load64_le(block + lane * sizeof(uint64_t));
    }
}

static fc_status shake_run(size_t rate, const uint8_t *input, size_t input_len,
                           uint8_t *output, size_t output_len)
{
    uint64_t state[25];
    size_t offset = 0;
    size_t produced = 0;

    memset(state, 0, sizeof(state));

    /* Absorb complete rate blocks, one 64-bit lane at a time. */
    while (input_len - offset >= rate) {
        xor_block(state, input + offset, rate);
        keccak_f1600(state);
        offset += rate;
    }

    /* Absorb the final partial block with SHAKE padding: suffix 0x1F
     * right after the data, terminating 1 bit in the last rate byte. */
    {
        uint8_t block[168]; /* largest rate used here is 168 (SHAKE128) */
        size_t tail_len = input_len - offset;
        size_t lane;

        memset(block, 0, sizeof(block));
        if (tail_len != 0U) {
            memcpy(block, input + offset, tail_len);
        }
        block[tail_len] = 0x1FU;
        block[rate - 1U] |= 0x80U;
        for (lane = 0; lane < rate / sizeof(uint64_t); ++lane) {
            state[lane] ^= load64_le(block + lane * sizeof(uint64_t));
        }
        keccak_f1600(state);
    }

    /* Squeeze whole lanes, permuting between rate-sized chunks. */
    while (produced < output_len) {
        size_t lane;
        size_t chunk = output_len - produced;

        if (chunk > rate) {
            chunk = rate;
        }
        for (lane = 0; lane < rate / sizeof(uint64_t); ++lane) {
            uint8_t lane_bytes[8];

            store64_le(lane_bytes, state[lane]);
            if (chunk >= sizeof(uint64_t)) {
                memcpy(output + produced, lane_bytes, sizeof(uint64_t));
                produced += sizeof(uint64_t);
                chunk -= sizeof(uint64_t);
            } else {
                memcpy(output + produced, lane_bytes, chunk);
                produced += chunk;
                chunk = 0;
            }
            if (chunk == 0U) {
                break;
            }
        }
        if (produced < output_len) {
            keccak_f1600(state);
        }
    }
    return FC_OK;
}

fc_status fc_shake128(const uint8_t *input, size_t input_len, uint8_t *output,
                      size_t output_len)
{
    if ((input == NULL && input_len != 0U) ||
        (output == NULL && output_len != 0U)) {
        return FC_ERROR_INVALID_ARGUMENT;
    }
    return shake_run(168U, input, input_len, output, output_len);
}

fc_status fc_shake256(const uint8_t *input, size_t input_len, uint8_t *output,
                      size_t output_len)
{
    if ((input == NULL && input_len != 0U) ||
        (output == NULL && output_len != 0U)) {
        return FC_ERROR_INVALID_ARGUMENT;
    }
    return shake_run(136U, input, input_len, output, output_len);
}
