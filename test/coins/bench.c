// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

// For what POSIX adds to C: a directory of its own for the coins.
#define _POSIX_C_SOURCE 200809L

#include "chain/coins.h"
#include "test/bench.h"

#include "base/bytes.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

// What a node does with the coins when a block comes, without the checks
// of its signatures, which the library of SQIsign is measured for apart.
//
// A chain is made first. Blocks that create as many coins as a block has
// room for fill the database, to a million coins. A coin that the second
// block created is spread, a hundred blocks later, over as many keys as a
// block has room for transfers. Then the block that is measured: each of
// those coins goes from its key to two outputs, with a program that asks
// for the key and a signature of the size that SQIsign has. It is applied
// and taken back.
//
// The coins lie under what TMPDIR names, or under /tmp: in memory on most
// systems, where a commit of the database costs no write to a disk. With
// TMPDIR on a disk the commits are part of what is measured.

enum : size_t {
    FIRST_AT = BLOCK_HEADER_BYTES + 4,
    // A transaction that creates coins and pays nothing, and one that
    // pays one output.
    CREATING = TRANSACTION_HEAD_BYTES + TRANSACTION_WITNESSED_BYTES,
    CREATED = CREATING + TRANSACTION_OUTPUT_BYTES,
    // The outputs of a transaction that fills a block on its own, and the
    // blocks of them.
    FILLED = (BLOCK_IDENTIFIED_MAX - TRANSACTION_HEAD_BYTES) / TRANSACTION_OUTPUT_BYTES,
    FILLERS = 70,
    // A transfer: an input, two outputs, a program that asks for a key,
    // and the key with its signature. And the transfers that a block has
    // room for beside a transaction that pays its finder in one output.
    IDENTIFIED = TRANSACTION_HEAD_BYTES + TRANSACTION_INPUT_BYTES + 2 * TRANSACTION_OUTPUT_BYTES,
    WITNESS = TRANSACTION_WITNESS_BYTES + SCRIPT_KEY_PROGRAM,
    TRANSFER = IDENTIFIED + TRANSACTION_WITNESSED_BYTES + WITNESS + TRANSACTION_SIGNATURE_BYTES,
    TRANSFERS = (BLOCK_IDENTIFIED_MAX - TRANSACTION_HEAD_BYTES - TRANSACTION_OUTPUT_BYTES) /
                IDENTIFIED,
    // The block in which the coin is spread, and the most bytes of the
    // transactions of a block here.
    SPREAD_AT = 1 + COINS_MATURITY,
    BYTES = CREATED + TRANSFERS * TRANSFER,
    PLACE = 512,
    ROOM = (size_t)4 << 30,
};

static_assert(FILLED == 14363 && TRANSFERS == 4480 && TRANSFER == 891);
static_assert(FILLERS + 2 <= SPREAD_AT && FIRST_AT + BYTES <= BLOCK_BYTES_MAX);

// The target that nearly every identifier is at most.
enum : uint32_t { EASY = 0x40ffffff };

// A block as bytes, read, with its identifier.
struct built {
    uint8_t *bytes;
    struct block block;
    uint8_t id[BLOCK_ID_BYTES];
};

static struct coins coins;
static struct built measured;
static struct built empty;
static uint8_t filled[FILLERS][TRANSACTION_ID_BYTES];
static uint8_t anyone_digest[SCRIPT_DIGEST_BYTES];
static uint64_t drawn = 1;

static void must(bool done)
{
    if (!done) {
        abort();
    }
}

static double seconds(void)
{
    struct timespec now;

#if defined(TIME_MONOTONIC)
    timespec_get(&now, TIME_MONOTONIC);
#else
    timespec_get(&now, TIME_UTC);
#endif
    return (double)now.tv_sec + (double)now.tv_nsec * 1e-9;
}

// Every signature is taken to hold.
static bool held(void *, const struct transaction *, uint32_t,
                 const uint8_t[static TRANSACTION_DIGEST_BYTES])
{
    return true;
}

// Makes a block of the transactions that lie at bytes + FIRST_AT, `len`
// bytes of them: its roots are theirs, and its nonce the first that proves
// the work.
static void build(struct built *built, uint8_t *bytes, uint32_t height,
                  const uint8_t previous[static BLOCK_ID_BYTES], size_t len)
{
    uint8_t nonce[BLOCK_NONCE_BYTES] = {0};
    uint8_t roots[2][BLOCK_ID_BYTES];
    uint8_t digest[BLOCK_ID_BYTES];
    struct block_tree trees[2];
    uint32_t count = 0;

    block_tree_begin(&trees[0]);
    block_tree_begin(&trees[1]);
    for (size_t at = 0; at < len; count++) {
        const size_t taken = transaction_next(bytes + FIRST_AT + at, len - at);
        struct transaction transaction;

        must(taken != 0 && transaction_read(&transaction, bytes + FIRST_AT + at, taken));
        transaction_id(digest, &transaction);
        block_tree_add(&trees[0], digest);
        transaction_whole(digest, &transaction);
        block_tree_add(&trees[1], digest);
        at += taken;
    }
    block_tree_root(roots[0], &trees[0]);
    block_tree_root(roots[1], &trees[1]);
    do {
        block_write_header(bytes, height, previous, 1800000000, EASY, roots[0], roots[1], nonce);
        nonce[0]++;
    } while (!block_proved(bytes));
    block_write_count(bytes, count);
    built->bytes = bytes;
    must(block_read(&built->block, bytes, FIRST_AT + len));
    block_id(built->id, bytes);
}

// The identifier of the transaction that lies at `bytes`.
static void identify(uint8_t id[static TRANSACTION_ID_BYTES], const uint8_t *bytes, size_t len)
{
    struct transaction transaction;

    must(transaction_read(&transaction, bytes, len));
    transaction_id(id, &transaction);
}

// Key `k` of the transfers, which is no key of SQIsign: nothing here
// checks a signature.
static void key_of(uint8_t key[static TRANSACTION_KEY_BYTES], uint32_t k)
{
    memset(key, 0, TRANSACTION_KEY_BYTES);
    store32_le(key, k);
}

// Makes the chain, up to the block that is measured, which is built and
// not applied.
static void chain(uint8_t *bytes)
{
    static const uint8_t anyone[] = {SCRIPT_1};
    const uint64_t each = block_coins_found(1) / TRANSFERS;
    uint8_t *const first = bytes + FIRST_AT;
    uint8_t previous[BLOCK_ID_BYTES] = {0};
    uint8_t created[TRANSACTION_ID_BYTES];
    uint8_t spread[TRANSACTION_ID_BYTES];
    uint8_t signature[TRANSACTION_SQISIGN_BYTES] = {0};
    uint8_t program[SCRIPT_KEY_PROGRAM];
    uint8_t key[TRANSACTION_KEY_BYTES];
    uint8_t digest[SCRIPT_DIGEST_BYTES];
    struct built built;

    script_digest(anyone_digest, anyone, sizeof anyone);
    for (uint32_t height = 0; height < SPREAD_AT; height++) {
        size_t len = CREATING;

        if (height == 1) {
            // The coin that is spread later: all that the finder of the
            // block may take.
            len = (size_t)transaction_bytes(0, 1, 0, 0);
            transaction_write_head(first, height, 0, 1, 0, 0);
            transaction_write_output(first, 0, block_coins_found(1), anyone_digest);
            identify(created, first, len);
        } else if (height >= 2 && height < 2 + FILLERS) {
            len = (size_t)transaction_bytes(0, FILLED, 0, 0);
            transaction_write_head(first, height, 0, FILLED, 0, 0);
            for (uint32_t o = 0; o < FILLED; o++) {
                transaction_write_output(first, o, 1, anyone_digest);
            }
            identify(filled[height - 2], first, len);
        } else {
            transaction_write_head(first, height, 0, 0, 0, 0);
        }
        build(&built, bytes, height, previous, len);
        must(coins_apply(&coins, &built.block, built.id, held, nullptr) == COINS_DONE);
        memcpy(previous, built.id, sizeof previous);
    }

    // The coin is spread over the keys.
    uint8_t *const spreading = first + CREATING;
    const size_t spread_len =
        (size_t)transaction_bytes(1, TRANSFERS, TRANSACTION_WITNESS_BYTES + sizeof anyone, 0);

    transaction_write_head(first, SPREAD_AT, 0, 0, 0, 0);
    transaction_write_head(spreading, SPREAD_AT, 1, TRANSFERS,
                           TRANSACTION_WITNESS_BYTES + sizeof anyone, 0);
    transaction_write_input(spreading, 0, created, 0, 0);
    for (uint32_t k = 0; k < TRANSFERS; k++) {
        key_of(key, k);
        script_key_program(program, key);
        script_digest(digest, program, sizeof program);
        transaction_write_output(spreading, k, each, digest);
    }
    transaction_write_witness(transaction_write_witnesses(spreading), anyone, sizeof anyone,
                              nullptr, 0);
    identify(spread, spreading, spread_len);
    build(&built, bytes, SPREAD_AT, previous, CREATING + spread_len);
    must(coins_apply(&coins, &built.block, built.id, held, nullptr) == COINS_DONE);
    memcpy(previous, built.id, sizeof previous);

    // A block of no transfer, and the block of the transfers: each from
    // its key to two outputs of anyone, and the tenth to the finder.
    static uint8_t none[FIRST_AT + CREATING];

    transaction_write_head(none + FIRST_AT, SPREAD_AT + 1, 0, 0, 0, 0);
    build(&empty, none, SPREAD_AT + 1, previous, CREATING);
    transaction_write_head(first, SPREAD_AT + 1, 0, 1, 0, 0);
    transaction_write_output(first, 0, block_coins_found(SPREAD_AT + 1), anyone_digest);
    for (uint32_t k = 0; k < TRANSFERS; k++) {
        uint8_t *const transfer = first + CREATED + (size_t)k * TRANSFER;

        key_of(key, k);
        script_key_program(program, key);
        transaction_write_head(transfer, SPREAD_AT + 1, 1, 2, WITNESS, 1);
        transaction_write_input(transfer, 0, spread, k, 0);
        transaction_write_output(transfer, 0, each / 2, anyone_digest);
        transaction_write_output(transfer, 1, each - each / 2, anyone_digest);
        transaction_write_witness(transaction_write_witnesses(transfer), program, sizeof program,
                                  nullptr, 0);
        transaction_write_key(transfer, 0, key);
        transaction_write_signature(transfer, 0, signature);
    }
    build(&measured, bytes, SPREAD_AT + 1, previous, BYTES);
}

static void apply_and_undo(void)
{
    must(coins_apply(&coins, &empty.block, empty.id, held, nullptr) == COINS_DONE);
    must(coins_undo(&coins, &empty.block, empty.id) == COINS_DONE);
}

// A coin of those that fill the database, another with every call.
static void get(void)
{
    struct coins_coin coin;

    drawn = drawn * UINT64_C(6364136223846793005) + UINT64_C(1442695040888963407);
    must(coins_get(&coins, filled[(drawn >> 33) % FILLERS], (uint32_t)((drawn >> 12) % FILLED),
                   &coin) == COINS_DONE);
}

static void whole(void)
{
    uint8_t digest[TRANSACTION_DIGEST_BYTES];
    uint64_t count;

    must(coins_whole(&coins, &count, digest));
}

void bench_coins(void)
{
    enum { REPEATS = 7 };
    const char *under = getenv("TMPDIR");
    uint8_t *bytes = malloc(FIRST_AT + BYTES);
    uint8_t digest[TRANSACTION_DIGEST_BYTES];
    char path[PLACE];
    char file[PLACE + 16];
    double applied = 0;
    double undone = 0;
    uint64_t count;

    snprintf(path, sizeof path, "%s/flowcoin-coins-XXXXXX",
             under != nullptr && under[0] != '\0' ? under : "/tmp");
    must(bytes != nullptr && mkdtemp(path) != nullptr);
    must(coins_open(&coins, path, ROOM));
    chain(bytes);
    must(coins_whole(&coins, &count, digest) && count == FILLERS * FILLED + TRANSFERS);

    for (int repeat = 0; repeat < REPEATS; repeat++) {
        const double start = seconds();

        must(coins_apply(&coins, &measured.block, measured.id, held, nullptr) == COINS_DONE);
        const double between = seconds();

        must(coins_undo(&coins, &measured.block, measured.id) == COINS_DONE);
        const double end = seconds();

        applied = repeat == 0 || between - start < applied ? between - start : applied;
        undone = repeat == 0 || end - between < undone ? end - between : undone;
    }
    printf("  %-48s %10.2f ms\n", "coins_apply, 4480 transfers", applied * 1e3);
    printf("  %-48s %10.2f ms\n", "coins_undo of them", undone * 1e3);
    bench("coins_apply and coins_undo, no transfer", apply_and_undo, 1, 0);
    bench("coins_get", get, 1, 0);
    bench("coins_whole, a coin", whole, (size_t)count, 0);

    coins_close(&coins);
    snprintf(file, sizeof file, "%s/data.mdb", path);
    must(unlink(file) == 0);
    snprintf(file, sizeof file, "%s/lock.mdb", path);
    must(unlink(file) == 0);
    must(rmdir(path) == 0);
    free(bytes);
}
