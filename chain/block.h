// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#ifndef BLOCK_H
#define BLOCK_H

#include "chain/transaction.h"

#include <stddef.h>
#include <stdint.h>

// A block: which bytes are one, what names it, and what coins it makes.
//
// A block is a header, the number of its transactions and the
// transactions, one after the other. The bytes of a header, every number
// with its lowest byte first:
//
//   version       4 bytes   BLOCK_VERSION
//   height        4         how many blocks the chain has before it
//   previous      64        the identifier of the block before it
//   time          8         seconds since the start of 1970
//   target        4         the form of its target (work.h)
//   transactions  64        the root of the identifiers of its
//                           transactions
//   witnesses     64        the root of their digests with what the
//                           identifiers leave out
//   nonce         16        what is changed to find the block
//
// The identifier of a block is the digest of its header, and the proof of
// the work that went into the block: read as a number, it is at most the
// target. The nonce stands last, so that whoever looks for a block
// computes over everything before it once.
//
// A root is the digest of a tree. The digests that it is of are its
// leaves; two of them are joined in a digest, as many pairs as there
// are, and a leaf without one beside it goes up as it is; and so on with
// what came of that, until one digest is left. No digest is taken twice
// to fill a pair, and what joins two is a digest of another kind than a
// leaf is, so two lists of leaves do not come to one root.
//
// The first transaction of a block creates coins: it has no inputs, and
// the height of its block. No other does, and none has a height above
// that of its block.
//
// What is checked here is what a block says of itself. Whether it follows
// a block, at what time and with what target, and whether its
// transactions spend what is theirs to spend, is for whoever has the
// chain to say.

enum : uint32_t {
    BLOCK_VERSION = 1,
    // The blocks after which the new coins of a block are half as many.
    BLOCK_HALVING = 210000,
};

enum : uint64_t {
    // The new coins of the first blocks that have any, in the smallest
    // unit, of which a coin has 100 000 000: 50 coins.
    BLOCK_COINS = UINT64_C(5000000000),
    // The new coins of all the blocks of a chain together:
    // 20 999 949.9769 coins.
    BLOCK_COINS_ALL = UINT64_C(2099994997690000),
};

enum : size_t {
    BLOCK_ID_BYTES = 64,
    BLOCK_NONCE_BYTES = 16,
    BLOCK_HEADER_BYTES = 228,
    // The most bytes of a block, with everything in it: 4 MiB. And the
    // most of them that the identifiers of its transactions cover, the
    // inputs and the outputs, which stay when the programs and the
    // signatures of a block are dropped: 1 MiB.
    BLOCK_BYTES_MAX = 4194304,
    BLOCK_IDENTIFIED_MAX = 1048576,
};

// A header that was read.
struct block_header {
    uint32_t height;
    const uint8_t *previous;
    uint64_t time;
    uint32_t target;
    const uint8_t *transactions;
    const uint8_t *witnesses;
    const uint8_t *nonce;
};

// A block that was read: its header, how many transactions it has, and
// where the first of them lies. Each is as long as transaction_next()
// says, and the next follows it.
struct block {
    struct block_header header;
    uint32_t count;
    const uint8_t *first;
    size_t len;
};

// The parts of a header, wherever they lead: nothing is checked.
struct block_header block_header(const uint8_t header[static BLOCK_HEADER_BYTES]);

// The identifier of the block with a header.
void block_id(uint8_t id[static BLOCK_ID_BYTES], const uint8_t header[static BLOCK_HEADER_BYTES]);

// Whether a header is one of this version whose identifier is at most the
// target that the header names, which then is the form of one.
[[nodiscard]] bool block_proved(const uint8_t header[static BLOCK_HEADER_BYTES]);

// A tree in the making: leaves are added one by one, and the root of
// those that were added is there to ask for after each. `leaves` is how
// many were added. Where that number has bit n set, kept[n] is the root
// of 2^n of them, which waits for as many more to be joined with; the
// leaves that came first are in the highest such place. So a tree of
// fewer than 2^32 leaves takes memory for 32 digests, and no more.
struct block_tree {
    uint64_t leaves;
    uint8_t kept[32][BLOCK_ID_BYTES];
};

// A tree is begun, and a leaf is added to one that has fewer than
// 2^32 - 1: an assertion stops one more.
void block_tree_begin(struct block_tree *tree);
void block_tree_add(struct block_tree *tree, const uint8_t leaf[static BLOCK_ID_BYTES]);

// The root of the leaves that were added, which are one at least: an
// assertion stops a tree without a leaf.
void block_tree_root(uint8_t root[static BLOCK_ID_BYTES], const struct block_tree *tree);

// Reads a block. Returns whether the `len` bytes are one, and fills
// `block` only if they are: at most BLOCK_BYTES_MAX, a header that
// block_proved() holds for, one transaction at least, each of them a
// transaction (transaction_read), the first one creating coins with the
// height of the block and no other creating any or having a height above
// it, no byte beside them, at most BLOCK_IDENTIFIED_MAX bytes that their
// identifiers cover, and the two roots those of the transactions.
[[nodiscard]] bool block_read(struct block *block, const uint8_t *bytes, size_t len);

// The new coins of a block of a height, in the smallest unit: none in the
// first block of a chain, BLOCK_COINS in the blocks after it, and half as
// many, rounded down, after every BLOCK_HALVING blocks.
uint64_t block_coins(uint32_t height);

// The part of them that whoever found the block may pay out, a tenth,
// rounded down. The rest is for the training of the model.
uint64_t block_coins_found(uint32_t height);

// A block is written as its header, into BLOCK_HEADER_BYTES bytes, the
// number of its transactions after that, and the transactions, the first
// of them where block_write_count() returns.
void block_write_header(uint8_t header[static BLOCK_HEADER_BYTES], uint32_t height,
                        const uint8_t previous[static BLOCK_ID_BYTES], uint64_t time,
                        uint32_t target, const uint8_t transactions[static BLOCK_ID_BYTES],
                        const uint8_t witnesses[static BLOCK_ID_BYTES],
                        const uint8_t nonce[static BLOCK_NONCE_BYTES]);
uint8_t *block_write_count(uint8_t *bytes, uint32_t count);

#endif
