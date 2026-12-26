// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "chain/block.h"

#include "base/bytes.h"
#include "chain/work.h"
#include "crypto/keccak.h"

#include <assert.h>
#include <string.h>

// Where the parts of a header lie after its version, which is the first
// of them, and the bytes that hold the number of transactions after it.
enum : size_t {
    BLOCK_HEIGHT_AT = 4,
    BLOCK_PREVIOUS_AT = 8,
    BLOCK_TIME_AT = 72,
    BLOCK_TARGET_AT = 80,
    BLOCK_TRANSACTIONS_AT = 84,
    BLOCK_WITNESSES_AT = 148,
    BLOCK_NONCE_AT = 212,
    BLOCK_COUNT_BYTES = 4,
};

// An identifier is a number that a target is set against, and a digest as
// those of a transaction are.
static_assert(BLOCK_NONCE_AT + BLOCK_NONCE_BYTES == BLOCK_HEADER_BYTES);
static_assert((size_t)BLOCK_ID_BYTES == (size_t)WORK_BYTES &&
              (size_t)BLOCK_ID_BYTES == (size_t)TRANSACTION_ID_BYTES);

// The names of the two digests: cSHAKE256 under each is a function of
// its own, so the identifier of a block is none of a transaction, and
// what joins two digests in a tree is none of the digests that it joins.
static const uint8_t block_named[] = "FlowCoin block";
static const uint8_t block_tree_named[] = "FlowCoin tree";

struct block_header block_header(const uint8_t header[static BLOCK_HEADER_BYTES])
{
    return (struct block_header){
        .height = load32_le(header + BLOCK_HEIGHT_AT),
        .previous = header + BLOCK_PREVIOUS_AT,
        .time = load64_le(header + BLOCK_TIME_AT),
        .target = load32_le(header + BLOCK_TARGET_AT),
        .transactions = header + BLOCK_TRANSACTIONS_AT,
        .witnesses = header + BLOCK_WITNESSES_AT,
        .nonce = header + BLOCK_NONCE_AT,
    };
}

void block_id(uint8_t id[static BLOCK_ID_BYTES], const uint8_t header[static BLOCK_HEADER_BYTES])
{
    struct keccak sponge;

    // The name is a string of C, and the zero that ends it no part of it.
    cshake256_init(&sponge, block_named, sizeof block_named - 1);
    keccak_absorb(&sponge, header, BLOCK_HEADER_BYTES);
    keccak_squeeze(&sponge, id, BLOCK_ID_BYTES);
}

bool block_proved(const uint8_t header[static BLOCK_HEADER_BYTES])
{
    uint8_t id[BLOCK_ID_BYTES];

    block_id(id, header);
    return load32_le(header) == BLOCK_VERSION &&
           work_proves(id, load32_le(header + BLOCK_TARGET_AT));
}

// Joins two digests of a tree. The result may be written where either
// lies.
static void block_tree_join(uint8_t joined[static BLOCK_ID_BYTES],
                            const uint8_t left[static BLOCK_ID_BYTES],
                            const uint8_t right[static BLOCK_ID_BYTES])
{
    struct keccak sponge;

    cshake256_init(&sponge, block_tree_named, sizeof block_tree_named - 1);
    keccak_absorb(&sponge, left, BLOCK_ID_BYTES);
    keccak_absorb(&sponge, right, BLOCK_ID_BYTES);
    keccak_squeeze(&sponge, joined, BLOCK_ID_BYTES);
}

void block_tree_begin(struct block_tree *tree)
{
    tree->leaves = 0;
}

void block_tree_add(struct block_tree *tree, const uint8_t leaf[static BLOCK_ID_BYTES])
{
    uint8_t joined[BLOCK_ID_BYTES];
    size_t level = 0;

    assert(tree->leaves < UINT32_MAX);
    // The leaf is joined with what waits in the lowest place, the result
    // with what waits above that, and so on up to the first place where
    // nothing waits.
    memcpy(joined, leaf, sizeof joined);
    for (; (tree->leaves >> level & 1) != 0; level++) {
        block_tree_join(joined, tree->kept[level], joined);
    }
    memcpy(tree->kept[level], joined, sizeof joined);
    tree->leaves++;
}

void block_tree_root(uint8_t root[static BLOCK_ID_BYTES], const struct block_tree *tree)
{
    size_t level = 0;

    assert(tree->leaves != 0);
    // What waits lowest is the right of every join that is left to make,
    // and goes up as it is where nothing waits beside it.
    while ((tree->leaves >> level & 1) == 0) {
        level++;
    }
    memcpy(root, tree->kept[level], BLOCK_ID_BYTES);
    for (level++; tree->leaves >> level != 0; level++) {
        if ((tree->leaves >> level & 1) != 0) {
            block_tree_join(root, tree->kept[level], root);
        }
    }
}

bool block_read(struct block *block, const uint8_t *bytes, size_t len)
{
    if (len < BLOCK_HEADER_BYTES + BLOCK_COUNT_BYTES || len > BLOCK_BYTES_MAX ||
        !block_proved(bytes)) {
        return false;
    }
    const struct block_header header = block_header(bytes);
    const uint32_t count = load32_le(bytes + BLOCK_HEADER_BYTES);
    const uint8_t *at = bytes + BLOCK_HEADER_BYTES + BLOCK_COUNT_BYTES;
    size_t left = len - BLOCK_HEADER_BYTES - BLOCK_COUNT_BYTES;
    struct block_tree ids;
    struct block_tree wholes;
    uint8_t digest[BLOCK_ID_BYTES];
    size_t identified = 0;

    if (count == 0) {
        return false;
    }
    block_tree_begin(&ids);
    block_tree_begin(&wholes);
    for (uint32_t i = 0; i < count; i++) {
        // Where the bytes that are left hold no transaction, none are
        // taken, and no bytes are read as no transaction.
        const size_t taken = transaction_next(at, left);
        struct transaction transaction;

        if (!transaction_read(&transaction, at, taken)) {
            return false;
        }
        // The first creates the coins of the block and has its height.
        // Another creates none, and is not of a block above this one.
        if (i == 0 ? !transaction_creates(&transaction) || transaction.height != header.height
                   : transaction_creates(&transaction) || transaction.height > header.height) {
            return false;
        }
        // What stays of the block is what stays of its transactions.
        identified += transaction_identified_bytes(&transaction);
        if (identified > BLOCK_IDENTIFIED_MAX) {
            return false;
        }
        transaction_id(digest, &transaction);
        block_tree_add(&ids, digest);
        transaction_whole(digest, &transaction);
        block_tree_add(&wholes, digest);
        at += taken;
        left -= taken;
    }
    if (left != 0) {
        return false;
    }
    block_tree_root(digest, &ids);
    if (memcmp(digest, header.transactions, sizeof digest) != 0) {
        return false;
    }
    block_tree_root(digest, &wholes);
    if (memcmp(digest, header.witnesses, sizeof digest) != 0) {
        return false;
    }

    *block = (struct block){
        .header = header,
        .count = count,
        .first = bytes + BLOCK_HEADER_BYTES + BLOCK_COUNT_BYTES,
        .len = len,
    };
    return true;
}

uint64_t block_coins(uint32_t height)
{
    const uint32_t halvings = height / BLOCK_HALVING;

    // A number of 64 bits is not moved by 64 bits or more: by then there
    // is nothing left of the coins anyway.
    return height == 0 || halvings >= 64 ? 0 : BLOCK_COINS >> halvings;
}

uint64_t block_coins_found(uint32_t height)
{
    return block_coins(height) / 10;
}

void block_write_header(uint8_t header[static BLOCK_HEADER_BYTES], uint32_t height,
                        const uint8_t previous[static BLOCK_ID_BYTES], uint64_t time,
                        uint32_t target, const uint8_t transactions[static BLOCK_ID_BYTES],
                        const uint8_t witnesses[static BLOCK_ID_BYTES],
                        const uint8_t nonce[static BLOCK_NONCE_BYTES])
{
    store32_le(header, BLOCK_VERSION);
    store32_le(header + BLOCK_HEIGHT_AT, height);
    memcpy(header + BLOCK_PREVIOUS_AT, previous, BLOCK_ID_BYTES);
    store64_le(header + BLOCK_TIME_AT, time);
    store32_le(header + BLOCK_TARGET_AT, target);
    memcpy(header + BLOCK_TRANSACTIONS_AT, transactions, BLOCK_ID_BYTES);
    memcpy(header + BLOCK_WITNESSES_AT, witnesses, BLOCK_ID_BYTES);
    memcpy(header + BLOCK_NONCE_AT, nonce, BLOCK_NONCE_BYTES);
}

uint8_t *block_write_count(uint8_t *bytes, uint32_t count)
{
    store32_le(bytes + BLOCK_HEADER_BYTES, count);
    return bytes + BLOCK_HEADER_BYTES + BLOCK_COUNT_BYTES;
}
