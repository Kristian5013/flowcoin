// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

// For what POSIX adds to C: a directory of its own for the coins of a
// test, and the size of a page of memory.
#define _POSIX_C_SOURCE 200809L

#include "chain/coins.h"

#include "base/bytes.h"
#include "test/check.h"
#include "test/coins/vectors.h"
#include "test/suites.h"
#include "test/transaction/vectors.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

enum : size_t {
    BLOCKS = COUNT(coins_blocks),
    STEPS = COUNT(coins_steps),
    SIGNED = COUNT(coins_signed),
    PLACES = COUNT(coins_places),
    // Where the first transaction of a block lies, and how long a digest
    // is: the numbers of block.h, written here once more.
    FIRST_AT = 232,
    DIGEST = 64,
    // A transaction that creates coins and pays nothing.
    CREATING = TRANSACTION_HEAD_BYTES + TRANSACTION_WITNESSED_BYTES,
    // The most bytes of the name of a directory, and the room that the
    // coins of a test are given.
    PLACE = 512,
    ROOM = 64 * 1024 * 1024,
    // And the pages of a room that is too small for the steps of the model.
    ROOM_SMALL = 24,
    // Every output of a call is followed by this many bytes that hold
    // UNWRITTEN before it. One that no longer does was written by mistake.
    GUARD = 16,
};

enum { UNWRITTEN = 0x5c };

// The target that nearly every identifier is at most.
enum : uint32_t { EASY = 0x40ffffff };

static bool unwritten(const uint8_t *bytes, size_t len)
{
    return all_bytes(bytes, len, UNWRITTEN);
}

// The program of the model that anyone spends, and the digest that an
// output holds for it.
static uint8_t anyone[8];
static size_t anyone_len;
static uint8_t anyone_digest[DIGEST];

// A directory of its own for the coins of a test, under what TMPDIR names
// or under /tmp.
static void place_make(char path[static PLACE])
{
    const char *under = getenv("TMPDIR");

    snprintf(path, PLACE, "%s/flowcoin-coins-XXXXXX",
             under != nullptr && under[0] != '\0' ? under : "/tmp");
    CHECK(mkdtemp(path) != nullptr);
}

// Whether a file of such a directory is one that its owner reads and
// writes and nobody else does, as far as the process lets files be made
// so.
static bool place_owned(const char *path, const char *name)
{
    const mode_t mask = umask(0);
    char file[PLACE + 16];
    struct stat is;

    umask(mask);
    snprintf(file, sizeof file, "%s/%s", path, name);
    return stat(file, &is) == 0 && (is.st_mode & 0777) == (0600 & ~mask);
}

// Removes such a directory, which holds the two files of LMDB and nothing
// else.
static void place_remove(const char *path)
{
    char file[PLACE + 16];

    snprintf(file, sizeof file, "%s/data.mdb", path);
    CHECK(unlink(file) == 0);
    snprintf(file, sizeof file, "%s/lock.mdb", path);
    CHECK(unlink(file) == 0);
    CHECK(rmdir(path) == 0);
}

// The blocks of the model as their bytes, each in memory of its own that
// ends where the process may not read, as they are read and with their
// identifiers.
struct made {
    struct check_piece piece;
    size_t len;
    struct block block;
    uint8_t id[BLOCK_ID_BYTES];
};

static struct made made[BLOCKS];

static void make(void)
{
    anyone_len = unhex(anyone, sizeof anyone, coins_anyone);
    script_digest(anyone_digest, anyone, anyone_len);
    for (size_t b = 0; b < BLOCKS; b++) {
        const struct coins_block *vector = &coins_blocks[b];
        uint8_t expected[BLOCK_ID_BYTES];
        size_t len = 0;
        uint8_t *at;

        for (size_t p = 0; p < vector->pieces; p++) {
            len += strlen(coins_pieces[vector->first + p]) / 2;
        }
        made[b].len = len;
        made[b].piece = check_piece(len, false);
        at = made[b].piece.at;
        for (size_t p = 0; p < vector->pieces; p++) {
            const char *piece = coins_pieces[vector->first + p];

            at += unhex(at, strlen(piece) / 2, piece);
        }
        CHECK(at == made[b].piece.at + len);
        CHECK(block_read(&made[b].block, made[b].piece.at, len));
        block_id(made[b].id, made[b].piece.at);
        CHECK(unhex(expected, sizeof expected, vector->id) == sizeof expected);
        CHECK_BYTES(made[b].id, expected, sizeof expected);
    }
}

static void unmake(void)
{
    for (size_t b = 0; b < BLOCKS; b++) {
        check_piece_free(&made[b].piece);
    }
}

// The block of the step that the model names so.
static struct made *made_named(const char *what)
{
    for (size_t s = 0; s < STEPS; s++) {
        if (strcmp(coins_steps[s].what, what) == 0) {
            return &made[coins_steps[s].block];
        }
    }
    CHECK(false);
    return &made[0];
}

// How many signatures the transactions of a block have together.
static unsigned long signatures_of(const struct block *block)
{
    const uint8_t *at = block->first;
    size_t left = block->len - FIRST_AT;
    unsigned long signatures = 0;

    for (uint32_t i = 0; i < block->count; i++) {
        const size_t taken = transaction_next(at, left);
        struct transaction transaction;

        if (!transaction_read(&transaction, at, taken)) {
            CHECK(false);
            break;
        }
        signatures += transaction.signatures;
        at += taken;
        left -= taken;
    }
    return signatures;
}

// How the answers of the model take a signature to hold: its bytes are the
// pattern that the tests fill memory with, and it is asked of the digest
// that the model says its transaction is signed with. What is counted is
// how many signatures were asked about.
struct asked {
    unsigned long signatures;
};

static bool holds(void *context, const struct transaction *transaction, uint32_t at,
                  const uint8_t digest[static TRANSACTION_DIGEST_BYTES])
{
    struct asked *asked = context;
    uint8_t pattern[TRANSACTION_SQISIGN_BYTES];
    uint8_t id[TRANSACTION_ID_BYTES];
    uint8_t known[TRANSACTION_ID_BYTES];
    uint8_t covered[TRANSACTION_DIGEST_BYTES];
    bool covers = false;

    asked->signatures++;
    CHECK(at < transaction->signatures);
    transaction_id(id, transaction);
    for (size_t s = 0; s < SIGNED; s++) {
        CHECK(unhex(known, sizeof known, coins_signed[s].id) == sizeof known);
        if (memcmp(known, id, sizeof id) == 0) {
            CHECK(unhex(covered, sizeof covered, coins_signed[s].covered) == sizeof covered);
            covers = memcmp(covered, digest, sizeof covered) == 0;
        }
    }
    CHECK(covers);
    fill_pattern(pattern, sizeof pattern);
    return covers && at < transaction->signatures &&
           memcmp(transaction_signature(transaction, at), pattern, sizeof pattern) == 0;
}

// A signature that is taken to hold without a look at it, as by a caller
// that checked it before.
static bool held_before(void *context, const struct transaction *, uint32_t,
                        const uint8_t[static TRANSACTION_DIGEST_BYTES])
{
    CHECK(context == nullptr);
    return true;
}

// How many coins there are, and the digest of all of them.
struct whole {
    uint64_t count;
    uint8_t digest[TRANSACTION_DIGEST_BYTES];
};

static struct whole whole_of(struct coins *coins)
{
    struct whole whole = {0};
    uint8_t digest[TRANSACTION_DIGEST_BYTES + GUARD];

    memset(digest, UNWRITTEN, sizeof digest);
    CHECK(coins_whole(coins, &whole.count, digest));
    CHECK(unwritten(digest + TRANSACTION_DIGEST_BYTES, GUARD));
    memcpy(whole.digest, digest, sizeof whole.digest);
    return whole;
}

static bool whole_is(struct coins *coins, const struct whole *expected)
{
    const struct whole whole = whole_of(coins);

    return whole.count == expected->count &&
           memcmp(whole.digest, expected->digest, sizeof whole.digest) == 0;
}

// Where the coins stand after a step of the model, and what they are.
static void check_stand(struct coins *coins, const struct coins_step *step)
{
    const struct whole whole = whole_of(coins);
    struct coins_state state;
    uint8_t expected[BLOCK_ID_BYTES];

    memset(&state, UNWRITTEN, sizeof state);
    CHECK(coins_state(coins, &state));
    CHECK(state.blocks == step->blocks);
    CHECK(unhex(expected, sizeof expected, step->first) == sizeof expected);
    CHECK_BYTES(state.first, expected, sizeof expected);
    CHECK(unhex(expected, sizeof expected, step->last) == sizeof expected);
    CHECK_BYTES(state.last, expected, sizeof expected);
    CHECK(whole.count == step->count);
    CHECK(unhex(expected, sizeof expected, step->whole) == sizeof expected);
    CHECK_BYTES(whole.digest, expected, sizeof expected);
}

// A step of the model: a block is applied or taken back, with the
// signatures checked as the model takes them to hold.
static enum coins_result step_run(struct coins *coins, size_t s, struct asked *asked)
{
    const struct coins_step *step = &coins_steps[s];
    struct made *m = &made[step->block];

    return step->undo ? coins_undo(coins, &m->block, m->id)
                      : coins_apply(coins, &m->block, m->id, holds, asked);
}

// A step is run and held against the model: what it answers, where the
// coins stand after it, and that every signature of a block that was
// applied was asked about once.
static void step_check(struct coins *coins, size_t s)
{
    const struct coins_step *step = &coins_steps[s];
    const unsigned long failures = check_failures;
    struct asked asked = {0};

    CHECK(step_run(coins, s, &asked) == (step->done ? COINS_DONE : COINS_REFUSED));
    if (step->undo) {
        CHECK(asked.signatures == 0);
    } else if (step->done) {
        CHECK(asked.signatures == signatures_of(&made[step->block].block));
    }
    check_stand(coins, step);
    if (check_failures != failures) {
        printf("  in step %zu: %s\n", s, step->what);
    }
}

// The numbers of coins.h.
static void test_numbers(void)
{
    CHECK(COINS_MATURITY == 100);
    CHECK(COINS_COIN_BYTES == 78 && COINS_INPUTS_MAX == 14563);
    CHECK(COINS_SPENT_BYTES == 14563 * 78);
}

// What opens and what does not, and the coins of a directory that holds
// none.
static void test_open(struct coins *coins, const char *path)
{
    char other[PLACE + 16];
    FILE *file;

    // Where there is no directory, and where a file has the name. Coins
    // that did not open are closed by nothing.
    memset(coins, UNWRITTEN, sizeof *coins);
    snprintf(other, sizeof other, "%s/none", path);
    CHECK(!coins_open(coins, other, ROOM));
    coins_close(coins);
    snprintf(other, sizeof other, "%s/file", path);
    file = fopen(other, "w");
    CHECK(file != nullptr && fclose(file) == 0);
    memset(coins, UNWRITTEN, sizeof *coins);
    CHECK(!coins_open(coins, other, ROOM));
    coins_close(coins);
    CHECK(unlink(other) == 0);

    // No block was applied, and there is no coin: where the model stands
    // after a first step that is refused. So it is when the coins are
    // closed, twice, and opened again.
    memset(coins, UNWRITTEN, sizeof *coins);
    CHECK(coins_open(coins, path, ROOM));
    CHECK(place_owned(path, "data.mdb") && place_owned(path, "lock.mdb"));
    CHECK(coins_steps[0].blocks == 0 && coins_steps[0].count == 0 && !coins_steps[0].done);
    check_stand(coins, &coins_steps[0]);
    coins_close(coins);
    coins_close(coins);
    CHECK(coins_open(coins, path, ROOM));
    check_stand(coins, &coins_steps[0]);
}

// The steps of the model.
static void test_steps(struct coins *coins)
{
    for (size_t s = 0; s < STEPS; s++) {
        step_check(coins, s);
    }
}

// The outputs that the model names, as the last step leaves them.
static void test_places(struct coins *coins)
{
    size_t unspent = 0;

    for (size_t p = 0; p < PLACES; p++) {
        const struct coins_place *place = &coins_places[p];
        uint8_t id[TRANSACTION_ID_BYTES];
        uint8_t output[TRANSACTION_OUTPUT_BYTES];
        uint8_t got[sizeof(struct coins_coin) + GUARD];
        struct coins_coin coin;

        CHECK(unhex(id, sizeof id, place->id) == sizeof id);
        memset(got, UNWRITTEN, sizeof got);
        const enum coins_result result =
            coins_get(coins, id, place->index, (struct coins_coin *)got);

        CHECK(unwritten(got + sizeof coin, GUARD));
        if (!place->unspent) {
            // An output that was never made or that is spent: nothing is
            // written for it.
            CHECK(result == COINS_REFUSED);
            CHECK(unwritten(got, sizeof got));
            continue;
        }
        unspent++;
        CHECK(result == COINS_DONE);
        // The output is written, and no byte after it up to the height.
        CHECK(unwritten(got + offsetof(struct coins_coin, output) + sizeof coin.output,
                        offsetof(struct coins_coin, height) -
                            offsetof(struct coins_coin, output) - sizeof coin.output));
        memcpy(&coin, got, sizeof coin);
        CHECK(coin.height == place->height && coin.created == place->created);
        CHECK(unhex(output, sizeof output, place->output) == sizeof output);
        CHECK_BYTES(coin.output, output, sizeof output);
    }
    // The model names outputs of both kinds.
    CHECK(unspent != 0 && unspent != PLACES);
}

// The coins that were closed are the same when they are opened again.
static void test_reopened(struct coins *coins, const char *path)
{
    coins_close(coins);
    CHECK(coins_open(coins, path, ROOM));
    check_stand(coins, &coins_steps[STEPS - 1]);
    test_places(coins);
}

// A block that the tests make themselves, of transactions that are given
// as their bytes, one after the other: the roots are theirs, and the nonce
// is the first that proves the work. It lies in memory of its own that
// ends where the process may not read.
struct built {
    struct check_piece piece;
    size_t len;
    struct block block;
    uint8_t id[BLOCK_ID_BYTES];
};

// `read` says whether block_read() is to read the block. One that it
// refuses is described as whoever does not ask it would: by the parts of
// its header, the number of its transactions and where they lie.
static void build(struct built *built, uint32_t height,
                  const uint8_t previous[static BLOCK_ID_BYTES], const uint8_t *transactions,
                  size_t transactions_len, bool read)
{
    uint8_t nonce[BLOCK_NONCE_BYTES] = {0};
    uint8_t roots[2][BLOCK_ID_BYTES];
    uint8_t digest[BLOCK_ID_BYTES];
    struct block_tree trees[2];
    struct block refused;
    uint32_t count = 0;
    uint8_t *bytes;

    built->len = FIRST_AT + transactions_len;
    built->piece = check_piece(built->len, false);
    bytes = built->piece.at;
    memcpy(bytes + FIRST_AT, transactions, transactions_len);
    block_tree_begin(&trees[0]);
    block_tree_begin(&trees[1]);
    for (size_t at = 0; at < transactions_len;) {
        const uint8_t *from = bytes + FIRST_AT + at;
        const size_t taken = transaction_next(from, transactions_len - at);
        struct transaction transaction;

        if (taken == 0 || !transaction_read(&transaction, from, taken)) {
            CHECK(false);
            break;
        }
        transaction_id(digest, &transaction);
        block_tree_add(&trees[0], digest);
        transaction_whole(digest, &transaction);
        block_tree_add(&trees[1], digest);
        at += taken;
        count++;
    }
    block_tree_root(roots[0], &trees[0]);
    block_tree_root(roots[1], &trees[1]);
    do {
        block_write_header(bytes, height, previous, 1800000000, EASY, roots[0], roots[1], nonce);
        nonce[0]++;
    } while (!block_proved(bytes));
    CHECK(block_write_count(bytes, count) == bytes + FIRST_AT);
    block_id(built->id, bytes);
    if (read) {
        CHECK(block_read(&built->block, bytes, built->len));
        return;
    }
    CHECK(!block_read(&refused, bytes, built->len));
    built->block.header = block_header(bytes);
    built->block.count = count;
    built->block.first = bytes + FIRST_AT;
    built->block.len = built->len;
}

static void unbuild(struct built *built)
{
    check_piece_free(&built->piece);
}

// Where a place of the model names an output that is a coin: the first
// such place whose coin a block of a height created, or the one whose
// output holds a digest.
static const struct coins_place *place_created(uint32_t height)
{
    for (size_t p = 0; p < PLACES; p++) {
        if (coins_places[p].unspent && coins_places[p].created &&
            coins_places[p].height == height) {
            return &coins_places[p];
        }
    }
    CHECK(false);
    return &coins_places[0];
}

static const struct coins_place *place_holding(const uint8_t digest[static DIGEST])
{
    for (size_t p = 0; p < PLACES; p++) {
        uint8_t output[TRANSACTION_OUTPUT_BYTES];

        if (coins_places[p].unspent &&
            unhex(output, sizeof output, coins_places[p].output) == sizeof output &&
            memcmp(transaction_output_parts(output).digest, digest, DIGEST) == 0) {
            return &coins_places[p];
        }
    }
    CHECK(false);
    return &coins_places[0];
}

// Signatures of SQIsign, checked by its library where the caller names
// nothing else to check them: a coin that a key of the library's known
// answers spends is spent in a block that follows the model's last.
static void test_signed(struct coins *coins)
{
    enum : size_t {
        KEY = 4,
        WITNESS = TRANSACTION_WITNESS_BYTES + SCRIPT_KEY_PROGRAM,
        SPENDING = TRANSACTION_HEAD_BYTES + TRANSACTION_INPUT_BYTES + TRANSACTION_OUTPUT_BYTES +
                   TRANSACTION_WITNESSED_BYTES + WITNESS + TRANSACTION_SIGNATURE_BYTES,
    };
    static uint8_t bytes[CREATING + SPENDING];
    uint8_t *const spending = bytes + CREATING;
    uint8_t pk[TRANSACTION_KEY_BYTES];
    uint8_t sk[TRANSACTION_SECRET_BYTES];
    uint8_t locked[DIGEST];
    uint8_t program[SCRIPT_KEY_PROGRAM];
    uint8_t id[TRANSACTION_ID_BYTES];
    uint8_t made_id[TRANSACTION_ID_BYTES];
    uint8_t covered[TRANSACTION_DIGEST_BYTES];
    uint8_t other[TRANSACTION_DIGEST_BYTES];
    uint8_t signature[TRANSACTION_SQISIGN_BYTES];
    uint8_t wrong[TRANSACTION_SQISIGN_BYTES];
    struct transaction transaction;
    struct coins_state state;
    struct coins_coin coin;
    struct coins_coin got;
    struct built built;

    if (!check_sqisign()) {
        return;
    }
    CHECK(unhex(pk, sizeof pk, transaction_key_vectors[KEY].pk) == sizeof pk);
    CHECK(unhex(sk, sizeof sk, transaction_key_vectors[KEY].sk) == sizeof sk);
    CHECK(unhex(locked, sizeof locked, transaction_key_vectors[KEY].digest) == sizeof locked);

    const struct coins_place *place = place_holding(locked);
    const struct whole before = whole_of(coins);

    CHECK(unhex(id, sizeof id, place->id) == sizeof id);
    CHECK(coins_get(coins, id, place->index, &coin) == COINS_DONE);
    CHECK(coins_state(coins, &state));

    // The whole of the coin goes to anyone, in the block after the last.
    transaction_write_head(bytes, state.blocks, 0, 0, 0, 0);
    transaction_write_head(spending, state.blocks, 1, 1, (uint32_t)WITNESS, 1);
    transaction_write_input(spending, 0, id, place->index, 0);
    transaction_write_output(spending, 0, transaction_output_parts(coin.output).amount,
                             anyone_digest);
    script_key_program(program, pk);
    transaction_write_witness(transaction_write_witnesses(spending), program, sizeof program,
                              nullptr, 0);
    transaction_write_key(spending, 0, pk);
    memset(wrong, 0, sizeof wrong);
    transaction_write_signature(spending, 0, wrong);
    CHECK(transaction_read(&transaction, spending, SPENDING));
    transaction_id(made_id, &transaction);
    transaction_signed(covered, &transaction, coin.output, state.first);
    transaction_signed(other, &transaction, coin.output, state.last);
    CHECK(transaction_sign(signature, sk, covered));
    CHECK(transaction_sign(wrong, sk, other));

    // A signature that is made for another chain, the one whose first
    // block is the last of this one.
    transaction_write_signature(spending, 0, wrong);
    build(&built, state.blocks, state.last, bytes, sizeof bytes, true);
    CHECK(coins_apply(coins, &built.block, built.id, nullptr, nullptr) == COINS_REFUSED);
    CHECK(whole_is(coins, &before));
    unbuild(&built);

    // The signature of this chain with a bit changed. A caller that says
    // it has checked the signature is taken at its word.
    memcpy(wrong, signature, sizeof wrong);
    wrong[sizeof wrong / 2] ^= 4;
    transaction_write_signature(spending, 0, wrong);
    build(&built, state.blocks, state.last, bytes, sizeof bytes, true);
    CHECK(coins_apply(coins, &built.block, built.id, nullptr, nullptr) == COINS_REFUSED);
    CHECK(whole_is(coins, &before));
    CHECK(coins_apply(coins, &built.block, built.id, held_before, nullptr) == COINS_DONE);
    CHECK(coins_undo(coins, &built.block, built.id) == COINS_DONE);
    CHECK(whole_is(coins, &before));
    unbuild(&built);

    // And as it was made.
    transaction_write_signature(spending, 0, signature);
    build(&built, state.blocks, state.last, bytes, sizeof bytes, true);
    CHECK(coins_apply(coins, &built.block, built.id, nullptr, nullptr) == COINS_DONE);
    CHECK(coins_get(coins, id, place->index, &got) == COINS_REFUSED);
    CHECK(coins_get(coins, made_id, 0, &got) == COINS_DONE);
    CHECK(got.height == state.blocks && !got.created);
    CHECK_BYTES(got.output, transaction_output(&transaction, 0), TRANSACTION_OUTPUT_BYTES);
    CHECK(whole_of(coins).count == before.count);
    CHECK(coins_undo(coins, &built.block, built.id) == COINS_DONE);
    unbuild(&built);
    check_stand(coins, &coins_steps[STEPS - 1]);
}

// The transactions of the largest blocks that the tests make, each
// written to `to`, with the number of its bytes returned. One that creates
// coins and pays nothing:
static size_t write_creating(uint8_t *to, uint32_t height)
{
    transaction_write_head(to, height, 0, 0, 0, 0);
    return CREATING;
}

// One that spends a coin of anyone and makes `outputs` coins of a unit
// for anyone:
static size_t write_spread(uint8_t *to, uint32_t height,
                           const uint8_t id[static TRANSACTION_ID_BYTES], uint32_t index,
                           uint32_t outputs)
{
    const uint32_t witnesses = (uint32_t)(TRANSACTION_WITNESS_BYTES + anyone_len);

    transaction_write_head(to, height, 1, outputs, witnesses, 0);
    transaction_write_input(to, 0, id, index, 0);
    for (uint32_t o = 0; o < outputs; o++) {
        transaction_write_output(to, o, 1, anyone_digest);
    }
    transaction_write_witness(transaction_write_witnesses(to), anyone, anyone_len, nullptr, 0);
    return (size_t)transaction_bytes(1, outputs, witnesses, 0);
}

// And one that spends the first so many coins of two such transactions,
// whose identifiers stand in their order, and pays nothing.
static size_t write_gather(uint8_t *to, uint32_t height, const uint8_t *ids,
                           const uint32_t counts[static 2])
{
    const uint32_t inputs = counts[0] + counts[1];
    const uint32_t witnesses = inputs * (uint32_t)(TRANSACTION_WITNESS_BYTES + anyone_len);
    uint32_t at = 0;
    uint8_t *witness;

    transaction_write_head(to, height, inputs, 0, witnesses, 0);
    witness = transaction_write_witnesses(to);
    for (size_t n = 0; n < 2; n++) {
        for (uint32_t i = 0; i < counts[n]; i++) {
            transaction_write_input(to, at++, ids + n * TRANSACTION_ID_BYTES, i, 0);
            witness = transaction_write_witness(witness, anyone, anyone_len, nullptr, 0);
        }
    }
    return (size_t)transaction_bytes(inputs, 0, witnesses, 0);
}

// The block after two such transactions: it spends the first `first`
// coins of the one and the first `second` of the other, in a transaction
// or in two.
static void gather(struct built *built, uint8_t *bytes, uint32_t height,
                   const uint8_t previous[static BLOCK_ID_BYTES], const uint8_t *ids,
                   uint32_t first, uint32_t second, bool apart, bool read)
{
    size_t len = write_creating(bytes, height);

    if (apart) {
        len += write_gather(bytes + len, height, ids, (uint32_t[2]){first, 0});
        len += write_gather(bytes + len, height, ids, (uint32_t[2]){0, second});
    } else {
        len += write_gather(bytes + len, height, ids, (uint32_t[2]){first, second});
    }
    build(built, height, previous, bytes, len, read);
}

// The most inputs that the transactions of a block have: they fill the
// memory in which the coins keep what a block spends, to its last byte.
// The coins lie right before memory that the process may not touch, so a
// byte more would end the tests. And blocks of an input more, which
// block_read() does not read and which are refused here as well.
static void test_most(struct coins *coins)
{
    enum : uint32_t { SPREAD = 7300, MOST = 14563 };
    enum : size_t { BYTES = 2 * 1024 * 1024 };
    const struct coins_step *last = &coins_steps[STEPS - 1];
    uint8_t *bytes = malloc(BYTES);
    uint8_t ids[2 * TRANSACTION_ID_BYTES];
    uint8_t id[TRANSACTION_ID_BYTES];
    struct transaction transaction;
    struct coins_state state;
    struct coins_coin coin;
    struct built spread[2];
    struct built over;
    struct built full;
    struct whole before;
    struct whole after;

    if (bytes == nullptr) {
        CHECK(false);
        return;
    }
    CHECK(COINS_INPUTS_MAX == (size_t)MOST && 2 * SPREAD > MOST);
    CHECK(coins_state(coins, &state));

    // Two blocks, each with a transaction that makes SPREAD coins of a
    // coin that a block created a hundred blocks before.
    for (uint32_t n = 0; n < 2; n++) {
        const uint32_t height = state.blocks + n;
        const struct coins_place *place = place_created(height - COINS_MATURITY);
        uint8_t *const of = ids + n * TRANSACTION_ID_BYTES;
        const size_t created = write_creating(bytes, height);

        CHECK(unhex(id, sizeof id, place->id) == sizeof id);
        const size_t len = write_spread(bytes + created, height, id, place->index, SPREAD);

        CHECK(transaction_read(&transaction, bytes + created, len));
        transaction_id(of, &transaction);
        build(&spread[n], height, n == 0 ? state.last : spread[0].id, bytes, created + len,
              true);
        CHECK(coins_apply(coins, &spread[n].block, spread[n].id, nullptr, nullptr) ==
              COINS_DONE);
        CHECK(coins_get(coins, of, SPREAD - 1, &coin) == COINS_DONE);
        CHECK(coin.height == height && !coin.created);
        CHECK(coins_get(coins, of, SPREAD, &coin) == COINS_REFUSED);
    }
    // The transaction whose identifier comes first is the first of the
    // two from here on: its coins are the first inputs of whatever spends
    // coins of both.
    if (memcmp(ids, ids + TRANSACTION_ID_BYTES, TRANSACTION_ID_BYTES) > 0) {
        memcpy(id, ids, sizeof id);
        memcpy(ids, ids + TRANSACTION_ID_BYTES, sizeof id);
        memcpy(ids + TRANSACTION_ID_BYTES, id, sizeof id);
    }
    before = whole_of(coins);
    CHECK(before.count == last->count - 2 + 2 * SPREAD);

    // A transaction of an input more than there is memory for, and two
    // transactions that have an input more together.
    for (int apart = 0; apart < 2; apart++) {
        gather(&over, bytes, state.blocks + 2, spread[1].id, ids, SPREAD, MOST + 1 - SPREAD,
               apart != 0, false);
        CHECK(coins_apply(coins, &over.block, over.id, nullptr, nullptr) == COINS_REFUSED);
        CHECK(whole_is(coins, &before));
        unbuild(&over);
    }

    // As many inputs as there is memory for, in a block that is read: all
    // the coins of the first transaction, and of the second all but the
    // last ones.
    gather(&full, bytes, state.blocks + 2, spread[1].id, ids, SPREAD, MOST - SPREAD, false,
           true);
    CHECK(coins_apply(coins, &full.block, full.id, nullptr, nullptr) == COINS_DONE);
    CHECK(whole_of(coins).count == before.count - MOST);
    CHECK(coins_get(coins, ids, 0, &coin) == COINS_REFUSED);
    CHECK(coins_get(coins, ids, SPREAD - 1, &coin) == COINS_REFUSED);
    CHECK(coins_get(coins, ids + TRANSACTION_ID_BYTES, 0, &coin) == COINS_REFUSED);
    CHECK(coins_get(coins, ids + TRANSACTION_ID_BYTES, MOST - SPREAD - 1, &coin) ==
          COINS_REFUSED);
    CHECK(coins_get(coins, ids + TRANSACTION_ID_BYTES, MOST - SPREAD, &coin) == COINS_DONE);

    // It is not taken back as the block of an input more, which names
    // more coins than were kept of what the block spent. The input that
    // is more is its last, so nothing else is in the way of that.
    gather(&over, bytes, state.blocks + 2, spread[1].id, ids, SPREAD, MOST + 1 - SPREAD, false,
           false);
    after = whole_of(coins);
    CHECK(coins_undo(coins, &over.block, full.id) == COINS_FAILED);
    CHECK(whole_is(coins, &after));
    unbuild(&over);

    // The three blocks are taken back, and every coin is there again.
    CHECK(coins_undo(coins, &full.block, full.id) == COINS_DONE);
    CHECK(whole_is(coins, &before));
    CHECK(coins_undo(coins, &spread[1].block, spread[1].id) == COINS_DONE);
    CHECK(coins_undo(coins, &spread[0].block, spread[0].id) == COINS_DONE);
    check_stand(coins, last);
    unbuild(&full);
    unbuild(&spread[0]);
    unbuild(&spread[1]);
    free(bytes);
}

// What is passed for a block and is none that block_read() read, or not
// the block that the identifier is of.
static void test_by_hand(struct coins *coins)
{
    enum : size_t { BYTES = 1024 };
    const struct coins_step *last = &coins_steps[STEPS - 1];
    struct made *beside = made_named("a fee as large as the tenth, and a unit more for the finder");
    struct made *first = made_named("the first block");
    uint8_t bytes[BYTES];
    uint8_t id[TRANSACTION_ID_BYTES];
    struct check_piece piece;
    struct coins_state state;
    struct whole before;
    struct whole after;
    struct built built;
    struct block block;

    // The last block of the model is taken back as itself alone: not as a
    // block of its height that is another, and not as one of another
    // height, under its identifier.
    CHECK(last->done && !last->undo && beside->block.header.height == last->blocks - 1);
    CHECK(coins_undo(coins, &beside->block, made[last->block].id) == COINS_FAILED);
    CHECK(coins_undo(coins, &first->block, made[last->block].id) == COINS_REFUSED);
    check_stand(coins, last);

    // A block that follows it: a coin of anyone, which a block created a
    // hundred blocks before, becomes three.
    CHECK(coins_state(coins, &state));
    const struct coins_place *place = place_created(state.blocks - COINS_MATURITY);
    const size_t created = write_creating(bytes, state.blocks);

    CHECK(unhex(id, sizeof id, place->id) == sizeof id);
    const size_t len = created + write_spread(bytes + created, state.blocks, id, place->index, 3);

    CHECK(len <= sizeof bytes);
    build(&built, state.blocks, state.last, bytes, len, true);
    before = whole_of(coins);

    // It is refused where it is said to have no transaction, and where
    // fewer bytes are said to be there than the numbers of its second
    // transaction speak of.
    block = built.block;
    block.count = 0;
    CHECK(coins_apply(coins, &block, built.id, nullptr, nullptr) == COINS_REFUSED);
    block = built.block;
    block.len = FIRST_AT + created + TRANSACTION_HEAD_BYTES;
    CHECK(coins_apply(coins, &block, built.id, nullptr, nullptr) == COINS_REFUSED);
    block.len = built.len - 1;
    CHECK(coins_apply(coins, &block, built.id, nullptr, nullptr) == COINS_REFUSED);

    // And where its second transaction is of another version, which is
    // none.
    piece = check_piece(len, false);
    memcpy(piece.at, bytes, len);
    store32_le(piece.at + created, TRANSACTION_VERSION + 1);
    block = built.block;
    block.first = piece.at;
    CHECK(coins_apply(coins, &block, built.id, nullptr, nullptr) == COINS_REFUSED);
    CHECK(whole_is(coins, &before));

    // As it was read it is applied. It is not taken back as that block of
    // another version, nor as a block of fewer transactions or of a byte
    // less, nor as one of the height below or above, nor under an
    // identifier that is another in its first byte or in its last.
    CHECK(coins_apply(coins, &built.block, built.id, nullptr, nullptr) == COINS_DONE);
    after = whole_of(coins);
    CHECK(after.count == before.count + 2);
    CHECK(coins_undo(coins, &block, built.id) == COINS_FAILED);
    block = built.block;
    block.count = 1;
    CHECK(coins_undo(coins, &block, built.id) == COINS_FAILED);
    block.count = 0;
    CHECK(coins_undo(coins, &block, built.id) == COINS_FAILED);
    block = built.block;
    block.len = built.len - 1;
    CHECK(coins_undo(coins, &block, built.id) == COINS_FAILED);
    block = built.block;
    block.header.height = state.blocks - 1;
    CHECK(coins_undo(coins, &block, built.id) == COINS_REFUSED);
    block.header.height = state.blocks + 1;
    CHECK(coins_undo(coins, &block, built.id) == COINS_REFUSED);
    memcpy(id, built.id, sizeof id);
    id[0] ^= 1;
    CHECK(coins_undo(coins, &built.block, id) == COINS_REFUSED);
    id[0] ^= 1;
    id[sizeof id - 1] ^= 0x80;
    CHECK(coins_undo(coins, &built.block, id) == COINS_REFUSED);
    CHECK(whole_is(coins, &after));
    CHECK(coins_undo(coins, &built.block, built.id) == COINS_DONE);
    check_stand(coins, last);
    check_piece_free(&piece);
    unbuild(&built);
}

// Coins with too little room. The steps of the model are run until a call
// fails, which leaves the coins as they were; with more room the same
// call does what the model says, and so does every step after it.
static void test_room(struct coins *coins)
{
    const size_t page = (size_t)sysconf(_SC_PAGESIZE);
    char path[PLACE];
    size_t s = 0;

    place_make(path);
    // The database begins with two pages, and no table has room beside
    // them.
    CHECK(!coins_open(coins, path, 2 * page));
    coins_close(coins);
    CHECK(coins_open(coins, path, ROOM_SMALL * page));
    for (; s < STEPS; s++) {
        const struct coins_step *step = &coins_steps[s];
        struct asked asked = {0};
        const enum coins_result result = step_run(coins, s, &asked);

        if (result == COINS_FAILED) {
            break;
        }
        CHECK(result == (step->done ? COINS_DONE : COINS_REFUSED));
        check_stand(coins, step);
    }
    // There was room for some steps, and not for all.
    CHECK(s != 0 && s < STEPS);
    if (s != 0 && s < STEPS) {
        check_stand(coins, &coins_steps[s - 1]);
        coins_close(coins);
        CHECK(coins_open(coins, path, ROOM));
        check_stand(coins, &coins_steps[s - 1]);
        for (; s < STEPS; s++) {
            step_check(coins, s);
        }
    }
    coins_close(coins);
    place_remove(path);
}

// The stack that the calls take, that of LMDB with it, stays below 32 KiB
// where the signatures are checked as the model has it. The library of
// SQIsign takes more for one.
struct stack_call {
    struct coins *coins;
    struct made *block;
    const struct coins_place *place;
};

static void run_apply(void *argument)
{
    const struct stack_call *call = argument;
    struct asked asked = {0};

    CHECK(coins_apply(call->coins, &call->block->block, call->block->id, holds, &asked) ==
          COINS_DONE);
}

static void run_undo(void *argument)
{
    const struct stack_call *call = argument;

    CHECK(coins_undo(call->coins, &call->block->block, call->block->id) == COINS_DONE);
}

static void run_read(void *argument)
{
    const struct stack_call *call = argument;
    uint8_t id[TRANSACTION_ID_BYTES];
    struct coins_state state;
    struct coins_coin coin;
    struct whole whole;

    CHECK(unhex(id, sizeof id, call->place->id) == sizeof id);
    CHECK(coins_state(call->coins, &state));
    CHECK(coins_get(call->coins, id, call->place->index, &coin) == COINS_DONE);
    CHECK(coins_whole(call->coins, &whole.count, whole.digest));
}

static void test_stack(struct coins *coins)
{
    enum : size_t { MOST_STACK = 32 * 1024 };
    struct stack_call call = {coins, &made[coins_steps[STEPS - 1].block], place_created(4)};
    const size_t undo = check_stack(run_undo, &call).len;
    const size_t apply = check_stack(run_apply, &call).len;
    const size_t read = check_stack(run_read, &call).len;

    CHECK(undo < MOST_STACK && apply < MOST_STACK && read < MOST_STACK);
    check_stand(coins, &coins_steps[STEPS - 1]);
}

void test_coins(void)
{
    struct check_piece held = check_piece(sizeof(struct coins), false);
    struct coins *coins = (struct coins *)held.at;
    char path[PLACE];

    test_numbers();
    make();
    place_make(path);
    test_open(coins, path);
    test_steps(coins);
    test_places(coins);
    test_reopened(coins, path);
    test_signed(coins);
    test_most(coins);
    test_by_hand(coins);
    test_stack(coins);
    coins_close(coins);
    place_remove(path);
    test_room(coins);
    unmake();
    check_piece_free(&held);
}
