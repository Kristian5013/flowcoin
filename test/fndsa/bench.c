// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "crypto/fndsa.h"
#include "test/bench.h"
#include "test/fndsa/vectors.h"

#include <stdlib.h>

// The first signature of Falcon's submission to NIST, of a message of 33
// bytes.
static uint8_t key[FNDSA_PUBLIC_KEY_BYTES];
static uint8_t signature[FNDSA_SIGNATURE_BYTES];
static uint8_t message[64];
static size_t message_len;

// The bytes that a string of hexadecimal digits stands for, and how many
// they are.
static size_t unhex(uint8_t *out, size_t capacity, const char *hex)
{
    size_t len = 0;

    for (; hex[0] != '\0' && hex[1] != '\0'; hex += 2) {
        unsigned byte = 0;

        for (size_t i = 0; i < 2; i++) {
            const char digit = hex[i];

            byte = byte << 4 | (unsigned)(digit <= '9' ? digit - '0' : digit - 'a' + 10);
        }
        if (len == capacity) {
            abort();
        }
        out[len++] = (uint8_t)byte;
    }
    return len;
}

static void verify(void)
{
    if (!fndsa_verify(key, message, message_len, signature)) {
        abort();
    }
}

void bench_fndsa(void)
{
    if (unhex(key, sizeof key, fndsa_vectors[0].key) != sizeof key ||
        unhex(signature, sizeof signature, fndsa_vectors[0].signature) != sizeof signature) {
        abort();
    }
    message_len = unhex(message, sizeof message, fndsa_vectors[0].message);
    bench("fndsa_verify", verify, 1, 0);
}
