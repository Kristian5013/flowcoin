// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "chain/transaction.h"
#include "test/bench.h"

#include <stdlib.h>
#include <string.h>

#include "SQIsign/include/sig.h"

// What a node does with a transaction: a transfer from one key to two,
// which is the common one, and a transaction that gathers a thousand
// outputs of one key.

enum : uint32_t { MANY = 1000 };

enum : size_t {
    // The witness of an input of one key.
    WITNESS = TRANSACTION_WITNESS_BYTES + SCRIPT_KEY_PROGRAM,
    TRANSFER = TRANSACTION_HEAD_BYTES + TRANSACTION_INPUT_BYTES + 2 * TRANSACTION_OUTPUT_BYTES +
               TRANSACTION_WITNESSED_BYTES + WITNESS + TRANSACTION_SIGNATURE_BYTES,
    GATHERED = TRANSACTION_HEAD_BYTES + MANY * TRANSACTION_INPUT_BYTES + TRANSACTION_OUTPUT_BYTES +
               TRANSACTION_WITNESSED_BYTES + MANY * WITNESS + TRANSACTION_SIGNATURE_BYTES,
};

static uint8_t pk[TRANSACTION_KEY_BYTES];
static uint8_t sk[TRANSACTION_SECRET_BYTES];
static uint8_t program[SCRIPT_KEY_PROGRAM];
static uint8_t chain[TRANSACTION_ID_BYTES];

static uint8_t transfer[TRANSFER];
static uint8_t transfer_spent[TRANSACTION_OUTPUT_BYTES];
static uint8_t gathered[GATHERED];
static uint8_t gathered_spent[MANY * TRANSACTION_OUTPUT_BYTES];

// The transaction that a benchmark works on.
static const uint8_t *bytes;
static size_t len;
static const uint8_t *spent;
static struct transaction transaction;
static uint8_t digest[TRANSACTION_DIGEST_BYTES];

static void read(void)
{
    if (!transaction_read(&transaction, bytes, len)) {
        abort();
    }
}

static void identify(void)
{
    uint8_t id[TRANSACTION_ID_BYTES];

    transaction_id(id, &transaction);
}

static void spend(void)
{
    uint64_t fee;

    if (!transaction_spends(&transaction, spent, &fee)) {
        abort();
    }
}

static void whole(void)
{
    uint8_t all[TRANSACTION_DIGEST_BYTES];

    transaction_whole(all, &transaction);
}

static void cover(void)
{
    transaction_signed(digest, &transaction, spent, chain);
}

static void verify(void)
{
    if (!transaction_verify(&transaction, 0, digest)) {
        abort();
    }
}

// Everything that makes a transaction right, from its bytes.
static void check(void)
{
    read();
    spend();
    cover();
    verify();
}

// Writes a transaction of one key that spends `inputs` outputs of 10
// coins each and pays `outputs` times 4, and the outputs that it spends.
static void make(uint8_t *to, uint8_t *to_spent, uint32_t inputs, uint32_t outputs)
{
    static uint8_t signature[TRANSACTION_SQISIGN_BYTES];
    uint8_t output_digest[TRANSACTION_DIGEST_BYTES];
    uint8_t id[TRANSACTION_ID_BYTES] = {0};
    uint8_t *witness;

    script_digest(output_digest, program, sizeof program);
    transaction_write_head(to, 0, inputs, outputs, inputs * (uint32_t)WITNESS, 1);
    witness = transaction_write_witnesses(to);
    for (uint32_t i = 0; i < inputs; i++) {
        uint8_t *output = to_spent + i * TRANSACTION_OUTPUT_BYTES;

        // Identifiers that go up with the number of the input.
        id[0] = (uint8_t)(i >> 8);
        id[1] = (uint8_t)i;
        transaction_write_input(to, i, id, 0, 0);
        witness = transaction_write_witness(witness, program, sizeof program, nullptr, 0);
        memset(output, 0, 9);
        output[0] = 10;
        output[8] = TRANSACTION_FORM_SCRIPT;
        memcpy(output + 9, output_digest, sizeof output_digest);
    }
    for (uint32_t i = 0; i < outputs; i++) {
        transaction_write_output(to, i, 4, output_digest);
    }
    transaction_write_key(to, 0, pk);
    bytes = to;
    len = (size_t)transaction_bytes(inputs, outputs, inputs * (uint32_t)WITNESS, 1);
    spent = to_spent;
    read();
    cover();
    if (!transaction_sign(signature, sk, digest)) {
        abort();
    }
    transaction_write_signature(to, 0, signature);
}

void bench_transaction(void)
{
    // A key pair of the library of SQIsign, which draws it at random.
    if (sqisign_keypair(pk, sk) != 0) {
        abort();
    }
    script_key_program(program, pk);

    make(transfer, transfer_spent, 1, 2);
    if (len != TRANSFER) {
        abort();
    }
    bench("transaction_read, a transfer", read, 1, 0);
    bench("transaction_id", identify, 1, 0);
    bench("transaction_whole", whole, 1, len);
    bench("transaction_spends", spend, 1, 0);
    bench("transaction_signed", cover, 1, 0);
    bench("transaction_verify", verify, 1, 0);
    bench("a transfer from its bytes", check, 1, len);

    make(gathered, gathered_spent, MANY, 1);
    if (len != GATHERED) {
        abort();
    }
    bench("transaction_read, an input of a thousand", read, MANY, 0);
    bench("transaction_id, an input of a thousand", identify, MANY, 0);
    bench("transaction_spends, an input of a thousand", spend, MANY, 0);
    bench("transaction_signed, an input of a thousand", cover, MANY, 0);
    bench("a thousand outputs gathered, from the bytes", check, 1, len);
}
