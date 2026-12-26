// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#ifndef COINS_H
#define COINS_H

#include "chain/block.h"
#include "chain/transaction.h"

#include <stddef.h>
#include <stdint.h>

// The coins: the outputs of the transactions of a chain that no later
// transaction has spent. A block is applied to them: what its transactions
// spend goes, and what they make comes. The last block that was applied
// can be taken back, which is how a chain gives way to one that weighs
// more.
//
// What is decided here is what a block does with the coins. That its bytes
// are a block is for block_read() to say before, and whether its header
// follows the chain, at what time and with what target, is for whoever
// keeps the headers.
//
// The coins lie on disk in LMDB, the database in the directory LMDB, which
// is not written here. A block is applied or taken back in one transaction
// of the database: whatever stops the machine, the coins are those of a
// block that was applied whole. LMDB takes its memory from the system and
// its stack as it needs it; what this document says of the code here is
// not said of it.
//
// One call at a time is made with the coins that are open, and a process
// has the coins of a directory open once: LMDB asks for that.

enum : uint32_t {
    // A coin that a block created is spent in no block before it is this
    // many blocks old, as in Bitcoin.
    COINS_MATURITY = 100,
};

enum : size_t {
    // A coin as it is kept: the output, the height of the block that made
    // it in four bytes, and a byte that says whether that block created
    // it.
    COINS_COIN_BYTES = TRANSACTION_OUTPUT_BYTES + 5,
    // The most inputs that the transactions of a block have together, and
    // the bytes of the coins that they spend.
    COINS_INPUTS_MAX = BLOCK_IDENTIFIED_MAX / TRANSACTION_INPUT_BYTES,
    COINS_SPENT_BYTES = COINS_INPUTS_MAX * COINS_COIN_BYTES,
};

// What became of a call: it did what it was asked; or it was refused,
// because a rule of the coins says so; or it failed, because the database
// did not do what it was asked, or holds what the blocks that were applied
// did not leave in it. Nothing is changed by a call that is refused or
// that fails.
enum coins_result {
    COINS_DONE,
    COINS_REFUSED,
    COINS_FAILED,
};

// The coins of a chain, open. Its memory is its caller's, and most of it
// is where a call keeps what a block spends until that is written.
struct coins {
    void *environment;
    unsigned unspent;
    unsigned spent;
    unsigned state;
    uint8_t work[COINS_SPENT_BYTES];
};

// Where the coins stand: how many blocks were applied, which is the
// height of the next one, and the identifiers of the first of them, which
// names the chain, and of the last. Before the first block the two are
// zero.
struct coins_state {
    uint32_t blocks;
    uint8_t first[BLOCK_ID_BYTES];
    uint8_t last[BLOCK_ID_BYTES];
};

// A coin: an output, the height of the block that made it, and whether
// that block created it.
struct coins_coin {
    uint8_t output[TRANSACTION_OUTPUT_BYTES];
    uint32_t height;
    bool created;
};

// Opens the coins that a directory holds, and begins them where it holds
// none. The directory is there, and the coins are two files in it, which
// their owner reads and writes and nobody else. `room` is the most bytes
// that the coins may take on disk, a multiple of the size of a page of
// memory: it is address space, and takes no disk before it is used. A
// call that changes the coins fails when they would take more, and they
// are opened again with more room. Returns whether the coins are open.
// What was opened is closed by coins_close(), which does nothing to coins
// that are closed or that did not open.
[[nodiscard]] bool coins_open(struct coins *coins, const char *directory, size_t room);
void coins_close(struct coins *coins);

// Where the coins stand. Returns false if the database failed, and then
// writes nothing.
[[nodiscard]] bool coins_state(struct coins *coins, struct coins_state *state);

// How a signature is checked: whether signature `at` of a transaction is
// one of `digest`, which is what transaction_signed() gave for it.
typedef bool coins_verify(void *context, const struct transaction *transaction, uint32_t at,
                          const uint8_t digest[static TRANSACTION_DIGEST_BYTES]);

// Applies a block that block_read() read, whose identifier is `id`. It is
// the next block of the coins: of the height that as many blocks before it
// come to, and after the first it names the last one as the block before
// it. Every input of its transactions names a coin, which an earlier
// transaction of the same block may have made, and which is as old as the
// input says, and COINS_MATURITY blocks old where a block created it.
// Every transaction may spend what it names (transaction_spends), and each
// of its signatures holds. The first transaction pays no more than the
// tenth of the new coins that is for whoever found the block and what the
// other transactions leave over. The nine tenths that are for the training
// are paid by what a block records of the training, which is not written
// yet.
//
// `verify` checks the signatures, with `context` passed on to it. Where it
// is null, each is checked by transaction_verify(): that is the library of
// SQIsign, a signature after the other. A caller that has checked a
// signature before, or checks them on many processors, says so here.
[[nodiscard]] enum coins_result coins_apply(struct coins *coins, const struct block *block,
                                            const uint8_t id[static BLOCK_ID_BYTES],
                                            coins_verify *verify, void *context);

// Takes back the last block that was applied, which is `block` with the
// identifier `id`: what it made goes, and what it spent is there again.
// It is refused where the identifier or the height is not that of the
// last block, and it fails where what the coins kept of that block does
// not fit the block that is passed.
[[nodiscard]] enum coins_result coins_undo(struct coins *coins, const struct block *block,
                                           const uint8_t id[static BLOCK_ID_BYTES]);

// The coin that output `index` of the transaction `id` is, written only
// where the answer is COINS_DONE. COINS_REFUSED says that there is none:
// the output was never made, or it is spent.
[[nodiscard]] enum coins_result coins_get(struct coins *coins,
                                          const uint8_t id[static TRANSACTION_ID_BYTES],
                                          uint32_t index, struct coins_coin *coin);

// How many coins there are, and a digest of all of them with their places,
// by which two nodes see that they hold the same. Returns false if the
// database failed, and then writes nothing.
[[nodiscard]] bool coins_whole(struct coins *coins, uint64_t *count,
                               uint8_t digest[static TRANSACTION_DIGEST_BYTES]);

#endif
