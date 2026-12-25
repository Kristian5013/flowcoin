// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "sqisign/sqisign.h"
#include "test/bench.h"
#include "test/sqisign/vectors.h"

#include <stdlib.h>
#include <string.h>

// The verification of a signature: the first record of the known
// answers, whose message is 33 bytes.

static struct sqisign_work work;
static uint8_t key[SQISIGN_PUBLIC_BYTES];
static uint8_t signature[SQISIGN_SIGNATURE_BYTES];
static uint8_t message[33];

// Bytes from hex, which the answers are written in.
static void bytes_of(uint8_t *bytes, size_t len, const char *hex)
{
    if (strlen(hex) != 2 * len) {
        abort();
    }
    for (size_t i = 0; i < 2 * len; i++) {
        const char digit = hex[i];
        const uint8_t value = (uint8_t)(digit >= 'a' ? digit - 'a' + 10 : digit - '0');

        bytes[i / 2] = (uint8_t)(i % 2 == 0 ? value << 4 : bytes[i / 2] | value);
    }
}

static void verify(void)
{
    if (!sqisign_verify(&work, key, message, sizeof message, signature)) {
        abort();
    }
}

void bench_sqisign(void)
{
    const struct sqisign_vector *vector = &sqisign_vectors[0];

    bytes_of(key, sizeof key, vector->key);
    bytes_of(signature, sizeof signature, vector->signature);
    bytes_of(message, sizeof message, vector->message);
    bench("sqisign_verify", verify, 1, 0);
}
