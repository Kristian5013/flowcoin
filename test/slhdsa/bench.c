// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "crypto/slhdsa.h"
#include "test/bench.h"

#include <stdlib.h>

enum {
    // The length of a hash of the chain, which is what a signature signs.
    MESSAGE_LEN = 64,
    // The time a verification takes depends on the digits of what is
    // signed, by a few percent, so several signatures are verified.
    SIGNATURES = 4,
};

static uint8_t seed[SLHDSA_SEED_BYTES];
static uint8_t pk[SLHDSA_PUBLIC_KEY_BYTES];
static uint8_t sk[SLHDSA_SECRET_KEY_BYTES];
static uint8_t message[MESSAGE_LEN];
static uint8_t signatures[SIGNATURES][SLHDSA_SIGNATURE_BYTES];

static void keygen(void)
{
    slhdsa_keygen(pk, sk, seed);
}

static void sign(void)
{
    slhdsa_sign(signatures[0], sk, message, MESSAGE_LEN, nullptr, 0, nullptr);
}

static void verify(void)
{
    for (size_t i = 0; i < SIGNATURES; i++) {
        message[0] = (uint8_t)i;
        if (!slhdsa_verify(pk, message, MESSAGE_LEN, nullptr, 0, signatures[i],
                           SLHDSA_SIGNATURE_BYTES)) {
            abort();
        }
    }
    message[0] = 0;
}

void bench_slhdsa(void)
{
    for (size_t i = 0; i < SLHDSA_SEED_BYTES; i++) {
        seed[i] = (uint8_t)(167 * i + 13);
    }
    bench("slhdsa_keygen", keygen, 1, 0);

    // Signature 0 is the one that the benchmark of signing makes.
    for (size_t i = 1; i < SIGNATURES; i++) {
        message[0] = (uint8_t)i;
        slhdsa_sign(signatures[i], sk, message, MESSAGE_LEN, nullptr, 0, nullptr);
    }
    message[0] = 0;
    bench("slhdsa_sign", sign, 1, 0);
    bench("slhdsa_verify", verify, SIGNATURES, 0);
}
