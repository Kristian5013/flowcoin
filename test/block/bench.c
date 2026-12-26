// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "chain/block.h"
#include "test/bench.h"

#include "base/bytes.h"

#include <stdlib.h>
#include <string.h>

// What a node does with a block before it looks at the chain: the
// identifier of a header and the proof of its work, the root of a tree,
// and the reading of a block that is as large as one may be. It is made
// of the transfers from one key to two that such a block has room for,
// and of transactions whose witnesses take the bytes that are left.

enum : size_t {
    MOST = 16777216,
    FIRST_AT = BLOCK_HEADER_BYTES + 4,
    CREATED = TRANSACTION_HEAD_BYTES + TRANSACTION_OUTPUT_BYTES + TRANSACTION_WITNESSED_BYTES,
    TRANSFER_WITNESS = TRANSACTION_WITNESS_BYTES + SCRIPT_KEY_PROGRAM,
    TRANSFER = TRANSACTION_HEAD_BYTES + TRANSACTION_INPUT_BYTES + 2 * TRANSACTION_OUTPUT_BYTES +
               TRANSACTION_WITNESSED_BYTES + TRANSFER_WITNESS + TRANSACTION_SIGNATURE_BYTES,
    // A transaction of one input and no output without its witness, and
    // one with a program and items of 4096 bytes each.
    SPENT = TRANSACTION_HEAD_BYTES + TRANSACTION_INPUT_BYTES + TRANSACTION_WITNESSED_BYTES +
            TRANSACTION_WITNESS_BYTES,
    FILLED = SPENT + 2 * 4096,
    TRANSFERS = (MOST - FIRST_AT - CREATED - SPENT) / TRANSFER,
    REST = MOST - FIRST_AT - CREATED - TRANSFERS * TRANSFER,
    FILLERS = (REST - SPENT) / FILLED,
    LAST = REST - SPENT - FILLERS * FILLED,
    COUNT = 1 + TRANSFERS + FILLERS + 1,
};

static uint8_t *bytes;
static uint8_t leaves[2][COUNT][BLOCK_ID_BYTES];

static void identify(void)
{
    uint8_t id[BLOCK_ID_BYTES];

    block_id(id, bytes);
}

static void prove(void)
{
    if (!block_proved(bytes)) {
        abort();
    }
}

static void root(uint8_t to[static BLOCK_ID_BYTES], size_t which)
{
    struct block_tree tree;

    block_tree_begin(&tree);
    for (size_t n = 0; n < COUNT; n++) {
        block_tree_add(&tree, leaves[which][n]);
    }
    block_tree_root(to, &tree);
}

static void root_ids(void)
{
    uint8_t to[BLOCK_ID_BYTES];

    root(to, 0);
}

static void read(void)
{
    struct block block;

    if (!block_read(&block, bytes, MOST)) {
        abort();
    }
}

// Writes transaction `n` of the block and returns its length: one that
// creates coins, the transfers, and those with witnesses that fill the
// block. A program, items and a signature are the bytes that are there.
static size_t write(uint8_t *to, size_t n)
{
    const size_t witness = n + 1 < COUNT ? 2 * 4096 : LAST;
    const size_t program = witness < SCRIPT_PROGRAM_MAX ? witness : SCRIPT_PROGRAM_MAX;
    uint8_t id[TRANSACTION_ID_BYTES] = {0};
    uint8_t digest[TRANSACTION_DIGEST_BYTES] = {0};

    store32_le(id, (uint32_t)n);
    if (n == 0) {
        transaction_write_head(to, 9, 0, 1, 0, 0);
        transaction_write_output(to, 0, 500000000, digest);
        return CREATED;
    }
    if (n <= TRANSFERS) {
        transaction_write_head(to, 0, 1, 2, TRANSFER_WITNESS, 1);
        transaction_write_input(to, 0, id, 0, 0);
        transaction_write_output(to, 0, 3, digest);
        transaction_write_output(to, 1, 4, digest);
        store32_le(transaction_write_witnesses(to), SCRIPT_KEY_PROGRAM);
        store32_le(transaction_write_witnesses(to) + 4, 0);
        return TRANSFER;
    }
    transaction_write_head(to, 9, 1, 0, (uint32_t)(TRANSACTION_WITNESS_BYTES + witness), 0);
    transaction_write_input(to, 0, id, 0, 0);
    store32_le(transaction_write_witnesses(to), (uint32_t)program);
    store32_le(transaction_write_witnesses(to) + 4, (uint32_t)(witness - program));
    return SPENT + witness;
}

void bench_block(void)
{
    const uint8_t previous[BLOCK_ID_BYTES] = {0};
    uint8_t nonce[BLOCK_NONCE_BYTES] = {0};
    uint8_t roots[2][BLOCK_ID_BYTES];
    uint8_t *at;

    bytes = malloc(MOST);
    if (bytes == nullptr) {
        abort();
    }
    memset(bytes, 0x5c, MOST);
    at = block_write_count(bytes, COUNT);
    for (size_t n = 0; n < COUNT; n++) {
        const size_t len = write(at, n);
        struct transaction transaction;

        if (!transaction_read(&transaction, at, len)) {
            abort();
        }
        transaction_id(leaves[0][n], &transaction);
        transaction_whole(leaves[1][n], &transaction);
        at += len;
    }
    if (at != bytes + MOST) {
        abort();
    }
    root(roots[0], 0);
    root(roots[1], 1);
    do {
        block_write_header(bytes, 9, previous, 1800000000, 0x40ffffff, roots[0], roots[1], nonce);
        nonce[0]++;
    } while (!block_proved(bytes));

    bench("block_id", identify, 1, 0);
    bench("block_proved", prove, 1, 0);
    bench("the root of a full block, a transaction", root_ids, COUNT, 0);
    bench("block_read, a full block", read, 1, MOST);
    bench("block_read, a transaction of a full block", read, COUNT, 0);
    free(bytes);
    bytes = nullptr;
}
