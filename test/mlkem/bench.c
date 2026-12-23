// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "crypto/mlkem.h"
#include "test/bench.h"

#include <stdlib.h>

enum {
    // A key pair works with one matrix, and one matrix in ten has a
    // polynomial that takes a fourth block of SHAKE128 to sample. So the
    // times are averages over this many key pairs.
    PAIRS = 64,
};

static uint8_t seeds[PAIRS][MLKEM_SEED_BYTES];
static uint8_t randoms[PAIRS][MLKEM_RANDOM_BYTES];
static uint8_t eks[PAIRS][MLKEM_ENCAPSULATION_KEY_BYTES];
static uint8_t dks[PAIRS][MLKEM_DECAPSULATION_KEY_BYTES];
static uint8_t ciphertexts[PAIRS][MLKEM_CIPHERTEXT_BYTES];
static uint8_t secret[MLKEM_SHARED_SECRET_BYTES];

static void keygen(void)
{
    for (size_t i = 0; i < PAIRS; i++) {
        mlkem_keygen(eks[i], dks[i], seeds[i]);
    }
}

static void encaps(void)
{
    for (size_t i = 0; i < PAIRS; i++) {
        if (!mlkem_encaps(ciphertexts[i], secret, eks[i], randoms[i])) {
            abort();
        }
    }
}

static void decaps(void)
{
    for (size_t i = 0; i < PAIRS; i++) {
        mlkem_decaps(secret, dks[i], ciphertexts[i]);
    }
}

void bench_mlkem(void)
{
    // Seeds and random bytes that differ in their first byte.
    for (size_t i = 0; i < PAIRS; i++) {
        for (size_t j = 0; j < MLKEM_SEED_BYTES; j++) {
            seeds[i][j] = (uint8_t)(167 * j + 13);
        }
        for (size_t j = 0; j < MLKEM_RANDOM_BYTES; j++) {
            randoms[i][j] = (uint8_t)(167 * (j + MLKEM_SEED_BYTES) + 13);
        }
        seeds[i][0] = (uint8_t)i;
        randoms[i][0] = (uint8_t)i;
    }
    bench("mlkem_keygen", keygen, PAIRS, 0);
    bench("mlkem_encaps", encaps, PAIRS, 0);
    bench("mlkem_decaps", decaps, PAIRS, 0);
}
