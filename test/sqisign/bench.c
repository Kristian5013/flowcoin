// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "test/bench.h"

#include <stdlib.h>
#include <string.h>

#include "SQIsign/include/sig.h"

// What the library of SQIsign's authors takes to make a key pair, to sign
// and to verify, called as the code of FlowCoin calls it.

enum : size_t { PUBLIC = 169, SECRET = 549, SIGNATURE = 406 };

static const uint8_t message[33] = "thirty-three bytes of a message.";
static uint8_t key[PUBLIC];
static uint8_t secret[SECRET];
static uint8_t signature[SIGNATURE];

static void keypair(void)
{
    if (sqisign_keypair(key, secret) != 0) {
        abort();
    }
}

static void sign(void)
{
    unsigned long long len = 0;

    if (sqisign_sign_signature(signature, &len, message, sizeof message, secret) != 0) {
        abort();
    }
}

static void verify(void)
{
    if (sqisign_verify(signature, SIGNATURE, message, sizeof message, key) != 0) {
        abort();
    }
}

void bench_sqisign(void)
{
    bench("sqisign_keypair", keypair, 1, 0);
    bench("sqisign_sign_signature", sign, 1, 0);
    bench("sqisign_verify", verify, 1, 0);
}
