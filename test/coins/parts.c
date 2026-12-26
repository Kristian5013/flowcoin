// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

// Tests of what coins.c does where the database does not do what it is
// asked, and where it holds what no block wrote: neither is anything that
// a caller of coins.h brings about. Every call that coins.c makes of LMDB
// fails in its turn, in every step of the model, and the coins are then
// as they were, with nothing left open. And the tables are changed behind
// the coins, a record at a time, into what coins.c has to notice.
//
// So this file is coins.c with tests after it, and before it what stands
// in for LMDB where a test asks for that. The functions that coins.c
// offers are renamed here, to leave the names to the core that the other
// tests call.
#define _POSIX_C_SOURCE 200809L

#define coins_open coins_parts_open
#define coins_close coins_parts_close
#define coins_state coins_parts_state
#define coins_apply coins_parts_apply
#define coins_undo coins_parts_undo
#define coins_get coins_parts_get
#define coins_whole coins_parts_whole

#include "LMDB/libraries/liblmdb/lmdb.h"

#include <errno.h>
#include <stddef.h>

// What coins.c asks of LMDB goes through the functions below. Each leaves
// the call to LMDB, unless a test has one call fail: the calls that can
// fail are counted as they are made, from one, and the call of the number
// `fails` answers with an error of the system and does not reach the
// database. What is opened and closed is counted as well, so that a test
// sees what a call left open: an environment, a transaction or a cursor.
static struct {
    size_t calls;
    size_t fails;
    long environments;
    long transactions;
    long cursors;
} stood;

static bool stand_in(void)
{
    return ++stood.calls == stood.fails;
}

static int stood_env_create(MDB_env **environment)
{
    if (stand_in()) {
        return EIO;
    }
    const int result = mdb_env_create(environment);

    stood.environments += result == 0;
    return result;
}

static void stood_env_close(MDB_env *environment)
{
    stood.environments--;
    mdb_env_close(environment);
}

static int stood_env_set_maxdbs(MDB_env *environment, MDB_dbi tables)
{
    return stand_in() ? EIO : mdb_env_set_maxdbs(environment, tables);
}

static int stood_env_set_mapsize(MDB_env *environment, size_t size)
{
    return stand_in() ? EIO : mdb_env_set_mapsize(environment, size);
}

static int stood_env_open(MDB_env *environment, const char *path, unsigned flags,
                          mdb_mode_t mode)
{
    return stand_in() ? EIO : mdb_env_open(environment, path, flags, mode);
}

static int stood_txn_begin(MDB_env *environment, MDB_txn *parent, unsigned flags,
                           MDB_txn **transaction)
{
    if (stand_in()) {
        return EIO;
    }
    const int result = mdb_txn_begin(environment, parent, flags, transaction);

    stood.transactions += result == 0;
    return result;
}

// A transaction that could not be committed is over all the same, which is
// how LMDB has it.
static int stood_txn_commit(MDB_txn *transaction)
{
    stood.transactions--;
    if (stand_in()) {
        mdb_txn_abort(transaction);
        return EIO;
    }
    return mdb_txn_commit(transaction);
}

static void stood_txn_abort(MDB_txn *transaction)
{
    stood.transactions--;
    mdb_txn_abort(transaction);
}

static int stood_dbi_open(MDB_txn *transaction, const char *name, unsigned flags, MDB_dbi *table)
{
    return stand_in() ? EIO : mdb_dbi_open(transaction, name, flags, table);
}

static int stood_get(MDB_txn *transaction, MDB_dbi table, MDB_val *key, MDB_val *held)
{
    return stand_in() ? EIO : mdb_get(transaction, table, key, held);
}

static int stood_put(MDB_txn *transaction, MDB_dbi table, MDB_val *key, MDB_val *held,
                     unsigned flags)
{
    return stand_in() ? EIO : mdb_put(transaction, table, key, held, flags);
}

static int stood_del(MDB_txn *transaction, MDB_dbi table, MDB_val *key, MDB_val *held)
{
    return stand_in() ? EIO : mdb_del(transaction, table, key, held);
}

static int stood_cursor_open(MDB_txn *transaction, MDB_dbi table, MDB_cursor **cursor)
{
    if (stand_in()) {
        return EIO;
    }
    const int result = mdb_cursor_open(transaction, table, cursor);

    stood.cursors += result == 0;
    return result;
}

static void stood_cursor_close(MDB_cursor *cursor)
{
    stood.cursors--;
    mdb_cursor_close(cursor);
}

static int stood_cursor_get(MDB_cursor *cursor, MDB_val *key, MDB_val *held, MDB_cursor_op how)
{
    return stand_in() ? EIO : mdb_cursor_get(cursor, key, held, how);
}

#define mdb_env_create stood_env_create
#define mdb_env_close stood_env_close
#define mdb_env_set_maxdbs stood_env_set_maxdbs
#define mdb_env_set_mapsize stood_env_set_mapsize
#define mdb_env_open stood_env_open
#define mdb_txn_begin stood_txn_begin
#define mdb_txn_commit stood_txn_commit
#define mdb_txn_abort stood_txn_abort
#define mdb_dbi_open stood_dbi_open
#define mdb_get stood_get
#define mdb_put stood_put
#define mdb_del stood_del
#define mdb_cursor_open stood_cursor_open
#define mdb_cursor_close stood_cursor_close
#define mdb_cursor_get stood_cursor_get

#include "chain/coins.c"

// The tests below reach the database themselves.
#undef mdb_env_create
#undef mdb_env_close
#undef mdb_env_set_maxdbs
#undef mdb_env_set_mapsize
#undef mdb_env_open
#undef mdb_txn_begin
#undef mdb_txn_commit
#undef mdb_txn_abort
#undef mdb_dbi_open
#undef mdb_get
#undef mdb_put
#undef mdb_del
#undef mdb_cursor_open
#undef mdb_cursor_close
#undef mdb_cursor_get

#include "test/check.h"
#include "test/coins/vectors.h"
#include "test/suites.h"

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

enum : size_t {
    BLOCKS = COUNT(coins_blocks),
    STEPS = COUNT(coins_steps),
    PLACE = 512,
    ROOM = 64 * 1024 * 1024,
    // The most bytes of a record that a test puts into a table: more than
    // the coins have memory for, to the end of what they are.
    RECORD_MAX = COINS_SPENT_BYTES + 64,
};

enum { UNWRITTEN = 0x5c };

// A directory of its own for the coins of a test, under what TMPDIR names
// or under /tmp, and its removal with the two files that LMDB keeps.
static void place_make(char path[static PLACE])
{
    const char *under = getenv("TMPDIR");

    snprintf(path, PLACE, "%s/flowcoin-coins-XXXXXX",
             under != nullptr && under[0] != '\0' ? under : "/tmp");
    CHECK(mkdtemp(path) != nullptr);
}

static void place_remove(const char *path)
{
    char file[PLACE + 16];

    snprintf(file, sizeof file, "%s/data.mdb", path);
    CHECK(unlink(file) == 0);
    snprintf(file, sizeof file, "%s/lock.mdb", path);
    CHECK(unlink(file) == 0);
    CHECK(rmdir(path) == 0);
}

// The blocks of the model, as the tests of coins.h have them.
struct made {
    struct check_piece piece;
    size_t len;
    struct block block;
    uint8_t id[BLOCK_ID_BYTES];
};

static struct made made[BLOCKS];

static void make(void)
{
    for (size_t b = 0; b < BLOCKS; b++) {
        const struct coins_block *vector = &coins_blocks[b];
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
        CHECK(block_read(&made[b].block, made[b].piece.at, len));
        block_id(made[b].id, made[b].piece.at);
    }
}

static void unmake(void)
{
    for (size_t b = 0; b < BLOCKS; b++) {
        check_piece_free(&made[b].piece);
    }
}

// The step that the model names so.
static size_t step_named(const char *what)
{
    for (size_t s = 0; s < STEPS; s++) {
        if (strcmp(coins_steps[s].what, what) == 0) {
            return s;
        }
    }
    CHECK(false);
    return 0;
}

// The model takes a signature to hold whose bytes are the pattern that
// the tests fill memory with. What it is asked of, the tests of coins.h
// hold against the model.
static bool holds(void *, const struct transaction *transaction, uint32_t at,
                  const uint8_t[static TRANSACTION_DIGEST_BYTES])
{
    uint8_t pattern[TRANSACTION_SQISIGN_BYTES];

    fill_pattern(pattern, sizeof pattern);
    return memcmp(transaction_signature(transaction, at), pattern, sizeof pattern) == 0;
}

// Whether nothing is open but so many environments.
static bool open_are(long environments)
{
    return stood.environments == environments && stood.transactions == 0 && stood.cursors == 0;
}

// What is seen of the coins: where they stand, how many there are and the
// digest of all of them. No call fails while they are looked at.
struct seen {
    struct coins_state state;
    uint64_t count;
    uint8_t digest[TRANSACTION_DIGEST_BYTES];
};

static void see(struct coins *coins, struct seen *seen)
{
    stood.fails = 0;
    CHECK(coins_state(coins, &seen->state));
    CHECK(coins_whole(coins, &seen->count, seen->digest));
    CHECK(open_are(1));
}

static bool seen_still(struct coins *coins, const struct seen *before)
{
    struct seen now;

    see(coins, &now);
    return now.state.blocks == before->state.blocks &&
           memcmp(now.state.first, before->state.first, sizeof now.state.first) == 0 &&
           memcmp(now.state.last, before->state.last, sizeof now.state.last) == 0 &&
           now.count == before->count &&
           memcmp(now.digest, before->digest, sizeof now.digest) == 0;
}

// A step of the model, with the call of the number `fails` failing, or
// with none failing where that is zero. Returns what the step answered,
// and in `failed` whether the call that was to fail was made.
static enum coins_result step_run(struct coins *coins, size_t s, size_t fails, bool *failed)
{
    const struct coins_step *step = &coins_steps[s];
    struct made *m = &made[step->block];

    stood.calls = 0;
    stood.fails = fails;
    const enum coins_result result = step->undo
                                         ? coins_undo(coins, &m->block, m->id)
                                         : coins_apply(coins, &m->block, m->id, holds, nullptr);

    *failed = fails != 0 && stood.calls >= fails;
    stood.fails = 0;
    return result;
}

// A step of the model with every call of the database failing in its
// turn: the first one, then the second, and so on until the step makes
// fewer calls than that. Each time the step fails, the coins are as they
// were and nothing is left open. The run in which no call failed is the
// step of the model, with its answer.
static void step_failing(struct coins *coins, size_t s)
{
    const struct coins_step *step = &coins_steps[s];
    const unsigned long failures = check_failures;
    struct seen before;
    struct seen after;
    size_t fails = 1;
    bool failed;

    see(coins, &before);
    for (;; fails++) {
        const enum coins_result result = step_run(coins, s, fails, &failed);

        CHECK(open_are(1));
        if (!failed) {
            CHECK(result == (step->done ? COINS_DONE : COINS_REFUSED));
            break;
        }
        CHECK(result == COINS_FAILED);
        CHECK(seen_still(coins, &before));
    }
    // A step begins a transaction of the database at least, which can
    // fail.
    CHECK(fails > 1);
    see(coins, &after);
    CHECK(after.state.blocks == step->blocks && after.count == step->count);
    if (check_failures != failures) {
        printf("  in step %zu: %s\n", s, step->what);
    }
}

// Opening with every call failing in its turn: the coins do not open,
// nothing is left open, and to close them does nothing. Then they open.
static void open_failing(struct coins *coins, const char *path)
{
    size_t fails = 1;

    CHECK(open_are(0));
    for (;; fails++) {
        memset(coins, UNWRITTEN, sizeof *coins);
        stood.calls = 0;
        stood.fails = fails;
        const bool opened = coins_open(coins, path, ROOM);
        const bool failed = stood.calls >= fails;

        stood.fails = 0;
        if (!failed) {
            CHECK(opened && open_are(1));
            break;
        }
        CHECK(!opened && open_are(0));
        coins_close(coins);
        CHECK(open_are(0));
    }
    // An environment is made, told how many tables it has and how much
    // room, and opened; a transaction begins, opens the three tables and
    // is committed.
    CHECK(fails == 10);
}

// What is read of the coins with every call failing in its turn: where
// they stand, a coin, and the digest of all of them. What fails writes
// nothing.
static void test_reading(struct coins *coins, const uint8_t id[static TRANSACTION_ID_BYTES],
                         uint32_t index)
{
    struct seen before;
    size_t fails;
    bool failed;

    see(coins, &before);
    CHECK(before.count != 0);
    for (fails = 1;; fails++) {
        struct coins_state state;

        memset(&state, UNWRITTEN, sizeof state);
        stood.calls = 0;
        stood.fails = fails;
        const bool read = coins_state(coins, &state);

        failed = stood.calls >= fails;
        stood.fails = 0;
        CHECK(open_are(1));
        if (!failed) {
            CHECK(read && state.blocks == before.state.blocks);
            break;
        }
        CHECK(!read && all_bytes((const uint8_t *)&state, sizeof state, UNWRITTEN));
    }
    // A transaction begins, and the state is asked for.
    CHECK(fails == 3);

    for (fails = 1;; fails++) {
        struct coins_coin coin;

        memset(&coin, UNWRITTEN, sizeof coin);
        stood.calls = 0;
        stood.fails = fails;
        const enum coins_result got = coins_get(coins, id, index, &coin);

        failed = stood.calls >= fails;
        stood.fails = 0;
        CHECK(open_are(1));
        if (!failed) {
            CHECK(got == COINS_DONE);
            break;
        }
        CHECK(got == COINS_FAILED && all_bytes((const uint8_t *)&coin, sizeof coin, UNWRITTEN));
    }
    CHECK(fails == 3);

    for (fails = 1;; fails++) {
        uint8_t digest[TRANSACTION_DIGEST_BYTES];
        uint64_t count = UINT64_C(0x5c5c5c5c5c5c5c5c);

        memset(digest, UNWRITTEN, sizeof digest);
        stood.calls = 0;
        stood.fails = fails;
        const bool read = coins_whole(coins, &count, digest);

        failed = stood.calls >= fails;
        stood.fails = 0;
        CHECK(open_are(1));
        if (!failed) {
            CHECK(read && count == before.count);
            CHECK_BYTES(digest, before.digest, sizeof digest);
            break;
        }
        CHECK(!read && count == UINT64_C(0x5c5c5c5c5c5c5c5c));
        CHECK(all_bytes(digest, sizeof digest, UNWRITTEN));
    }
    // A transaction begins, a cursor is opened, and every coin is asked
    // for, and then one that is not there.
    CHECK(fails == 3 + before.count + 1);
}

// What a table holds under a key, as the tests keep it: whether anything,
// and the bytes.
struct record {
    bool there;
    size_t len;
    uint8_t bytes[RECORD_MAX];
};

// Puts a record under a key of a table, behind the coins, and returns in
// `was` what the table held there, unless that is null. A record that is
// not there takes away what the table held.
static void behind(struct coins *coins, MDB_dbi table, const uint8_t *key_bytes, size_t key_len,
                   struct record *now, struct record *was)
{
    uint8_t place[COINS_KEY_BYTES];
    MDB_txn *writing = nullptr;
    MDB_val key = coins_bytes(place, key_len);
    MDB_val held;

    CHECK(key_len <= sizeof place);
    memcpy(place, key_bytes, key_len);
    CHECK(mdb_txn_begin(coins->environment, nullptr, 0, &writing) == 0);
    const int found = mdb_get(writing, table, &key, &held);

    CHECK(found == 0 || found == MDB_NOTFOUND);
    if (was != nullptr) {
        was->there = found == 0;
        was->len = found == 0 ? held.mv_size : 0;
        CHECK(was->len <= sizeof was->bytes);
        if (was->len != 0) {
            memcpy(was->bytes, held.mv_data, was->len);
        }
    }
    if (found == 0) {
        CHECK(mdb_del(writing, table, &key, nullptr) == 0);
    }
    if (now->there) {
        held = coins_bytes(now->bytes, now->len);
        CHECK(mdb_put(writing, table, &key, &held, 0) == 0);
    }
    CHECK(mdb_txn_commit(writing) == 0);
}

// The records of the tests: what is put, and what was there.
static struct record put;
static struct record kept;
static struct record kept_too;

// The transactions of a block, read.
enum : size_t { TRANSACTIONS_MAX = 4 };

static uint32_t transactions_of(const struct block *block,
                                struct transaction transactions[static TRANSACTIONS_MAX])
{
    const uint8_t *at = block->first;
    size_t left = block->len - COINS_FIRST_AT;

    CHECK(block->count <= TRANSACTIONS_MAX);
    for (uint32_t i = 0; i < block->count && i < TRANSACTIONS_MAX; i++) {
        const size_t taken = transaction_next(at, left);

        CHECK(transaction_read(&transactions[i], at, taken));
        at += taken;
        left -= taken;
    }
    return block->count;
}

// Applies the block of a step, or takes it back, with no call failing.
static enum coins_result step_plain(struct coins *coins, size_t s)
{
    bool failed;

    return step_run(coins, s, 0, &failed);
}

// A database that holds, before a block is applied, what no block wrote.
// The block is that of the model which spends a coin of an earlier block
// in its second transaction, and in its third a coin that the second
// makes. `s` is the step that applies it, and `spent_coin` is given the
// coin of the earlier block as the table of coins holds it.
static void test_changed_before(struct coins *coins, size_t s,
                                uint8_t spent_coin[static COINS_COIN_BYTES])
{
    const struct coins_step *step = &coins_steps[s];
    const struct made *m = &made[step->block];
    const uint32_t height = m->block.header.height;
    struct transaction t[TRANSACTIONS_MAX];
    uint8_t spent[COINS_KEY_BYTES];
    uint8_t made_at[COINS_KEY_BYTES];
    uint8_t created_at[COINS_KEY_BYTES];
    uint8_t id[TRANSACTION_ID_BYTES];
    uint8_t at_height[4];
    uint8_t name[2];
    struct coins_state state;
    struct coins_coin coin;
    struct seen before;
    uint64_t count;

    CHECK(step->done && !step->undo && transactions_of(&m->block, t) == 3);
    CHECK(t[1].inputs == 1 && t[1].outputs == 2 && t[2].inputs == 1 && t[0].outputs == 1);
    const struct transaction_input input = transaction_input(&t[1], 0);

    coins_key(spent, input.id, input.index);
    transaction_id(id, &t[1]);
    coins_key(made_at, id, 0);
    transaction_id(id, &t[0]);
    coins_key(created_at, id, 0);
    store32_be(at_height, height);
    see(coins, &before);

    // The coin that the block spends, a byte shorter and a byte longer
    // than a coin is: the block is not applied, the coin is not read, and
    // no digest of all coins is made.
    for (int longer = 0; longer < 2; longer++) {
        put.there = false;
        behind(coins, coins->unspent, spent, sizeof spent, &put, &kept);
        CHECK(kept.there && kept.len == COINS_COIN_BYTES);
        put = kept;
        put.len = longer != 0 ? COINS_COIN_BYTES + 1 : COINS_COIN_BYTES - 1;
        behind(coins, coins->unspent, spent, sizeof spent, &put, nullptr);
        CHECK(step_plain(coins, s) == COINS_FAILED);
        CHECK(coins_get(coins, input.id, input.index, &coin) == COINS_FAILED);
        CHECK(!coins_whole(coins, &count, id));
        CHECK(open_are(1));
        behind(coins, coins->unspent, spent, sizeof spent, &kept, nullptr);
        CHECK(seen_still(coins, &before));
    }
    memcpy(spent_coin, kept.bytes, COINS_COIN_BYTES);

    // The coin as one of a block above this one, which no coin is, and as
    // one of this block: a coin that a block created is spent in no
    // transaction of that block.
    put = kept;
    store32_le(put.bytes + COINS_HEIGHT_AT, height + 1);
    behind(coins, coins->unspent, spent, sizeof spent, &put, nullptr);
    CHECK(step_plain(coins, s) == COINS_FAILED);
    store32_le(put.bytes + COINS_HEIGHT_AT, height);
    behind(coins, coins->unspent, spent, sizeof spent, &put, nullptr);
    CHECK(step_plain(coins, s) == COINS_REFUSED);
    behind(coins, coins->unspent, spent, sizeof spent, &kept, nullptr);
    CHECK(seen_still(coins, &before));

    // A key of the table of coins that is no place of a coin.
    put = kept;
    behind(coins, coins->unspent, spent, sizeof spent - 1, &put, nullptr);
    CHECK(!coins_whole(coins, &count, id));
    put.there = false;
    behind(coins, coins->unspent, spent, sizeof spent - 1, &put, nullptr);
    CHECK(seen_still(coins, &before));

    // A coin where the block makes one: in a transaction that spends, and
    // in the one that creates coins.
    put = kept;
    behind(coins, coins->unspent, made_at, sizeof made_at, &put, nullptr);
    CHECK(step_plain(coins, s) == COINS_FAILED);
    put.there = false;
    behind(coins, coins->unspent, made_at, sizeof made_at, &put, nullptr);
    put = kept;
    behind(coins, coins->unspent, created_at, sizeof created_at, &put, nullptr);
    CHECK(step_plain(coins, s) == COINS_FAILED);
    put.there = false;
    behind(coins, coins->unspent, created_at, sizeof created_at, &put, nullptr);
    CHECK(seen_still(coins, &before));

    // A record of what a block of this height spent.
    put.there = true;
    put.len = 0;
    behind(coins, coins->spent, at_height, sizeof at_height, &put, nullptr);
    CHECK(step_plain(coins, s) == COINS_FAILED);
    put.there = false;
    behind(coins, coins->spent, at_height, sizeof at_height, &put, nullptr);
    CHECK(seen_still(coins, &before));

    // Where the coins stand, a byte shorter and a byte longer than that
    // is: it is not read, no block is applied, and none is taken back.
    for (int longer = 0; longer < 2; longer++) {
        put.there = false;
        behind(coins, coins->state, coins_state_key(name).mv_data, 2, &put, &kept_too);
        CHECK(kept_too.there && kept_too.len == COINS_STATE_BYTES);
        put = kept_too;
        put.len = longer != 0 ? COINS_STATE_BYTES + 1 : COINS_STATE_BYTES - 1;
        behind(coins, coins->state, coins_state_key(name).mv_data, 2, &put, nullptr);
        CHECK(!coins_state(coins, &state));
        CHECK(step_plain(coins, s) == COINS_FAILED);
        CHECK(coins_undo(coins, &m->block, m->id) == COINS_FAILED);
        CHECK(open_are(1));
        behind(coins, coins->state, coins_state_key(name).mv_data, 2, &kept_too, nullptr);
        CHECK(seen_still(coins, &before));
    }

    // The coin holds so much that the two transactions leave over all the
    // coins that there will be, to the unit: the block is applied, and it
    // is taken back. With a unit more the database has failed, and so it
    // has where the first of the two alone leaves a unit more than that.
    const uint64_t second = transaction_output_parts(transaction_output(&t[1], 1)).amount -
                            t[2].paid;

    put = kept;
    store64_le(put.bytes, BLOCK_COINS_ALL - second + t[1].paid);
    behind(coins, coins->unspent, spent, sizeof spent, &put, nullptr);
    CHECK(step_plain(coins, s) == COINS_DONE);
    CHECK(coins_undo(coins, &m->block, m->id) == COINS_DONE);
    store64_le(put.bytes, BLOCK_COINS_ALL - second + t[1].paid + 1);
    behind(coins, coins->unspent, spent, sizeof spent, &put, nullptr);
    CHECK(step_plain(coins, s) == COINS_FAILED);
    store64_le(put.bytes, BLOCK_COINS_ALL + t[1].paid + 1);
    behind(coins, coins->unspent, spent, sizeof spent, &put, nullptr);
    CHECK(step_plain(coins, s) == COINS_FAILED);
    behind(coins, coins->unspent, spent, sizeof spent, &kept, nullptr);
    CHECK(seen_still(coins, &before));
}

// What a table holds under a key, by the name of the table: the bytes,
// and how many they are, or SIZE_MAX where it holds nothing there. And how
// many records the table has.
static size_t look(struct coins *coins, const char *table, const uint8_t *key_bytes,
                   size_t key_len, uint8_t *to, size_t room, size_t *records)
{
    uint8_t place[COINS_KEY_BYTES];
    MDB_txn *reading = nullptr;
    MDB_val key = coins_bytes(place, key_len);
    MDB_val held;
    MDB_stat has;
    MDB_dbi named;
    size_t len = SIZE_MAX;

    memcpy(place, key_bytes, key_len);
    *records = SIZE_MAX;
    CHECK(mdb_txn_begin(coins->environment, nullptr, MDB_RDONLY, &reading) == 0);
    if (mdb_dbi_open(reading, table, 0, &named) == 0) {
        CHECK(mdb_stat(reading, named, &has) == 0);
        *records = has.ms_entries;
        if (mdb_get(reading, named, &key, &held) == 0 && held.mv_size <= room) {
            len = held.mv_size;
            memcpy(to, held.mv_data, len);
        }
    }
    mdb_txn_abort(reading);
    return len;
}

// What the three tables hold after that block, in the numbers that the
// words of coins.c come to: a place of 68 bytes, a coin of 78, and where
// the coins stand in 132. `coin` is the coin that the second transaction
// of the block spent, as the table of coins held it before.
static void test_tables(struct coins *coins, size_t s, const uint8_t coin[static 78])
{
    enum : size_t { ROOM_FOR = 256 };
    const struct coins_step *step = &coins_steps[s];
    const struct made *m = &made[step->block];
    const uint32_t height = m->block.header.height;
    struct transaction t[TRANSACTIONS_MAX];
    uint8_t expected[BLOCK_ID_BYTES];
    uint8_t place[68];
    uint8_t got[ROOM_FOR];
    size_t records;

    CHECK(transactions_of(&m->block, t) == 3);

    // Where the coins stand: the number of the blocks with its lowest
    // byte first, the identifier of the first block and that of the last.
    CHECK(look(coins, "state", (const uint8_t *)"at", 2, got, sizeof got, &records) == 132);
    CHECK(records == 1);
    CHECK(load32_le(got) == step->blocks && step->blocks == height + 1);
    CHECK(unhex(expected, sizeof expected, step->first) == sizeof expected);
    CHECK_BYTES(got + 4, expected, 64);
    CHECK_BYTES(got + 68, m->id, 64);

    // A coin that the block created, and one that its last transaction
    // made: the output, the height with its lowest byte first, and
    // whether a block created it. The number of the output is the end of
    // its place, with its highest byte first.
    transaction_id(place, &t[0]);
    memset(place + 64, 0, 4);
    CHECK(look(coins, "coins", place, sizeof place, got, sizeof got, &records) == 78);
    CHECK(records == step->count);
    CHECK_BYTES(got, transaction_output(&t[0], 0), 73);
    CHECK(load32_le(got + 73) == height && got[77] == 1);
    transaction_id(place, &t[2]);
    place[67] = 1;
    CHECK(look(coins, "coins", place, sizeof place, got, sizeof got, &records) == 78);
    CHECK_BYTES(got, transaction_output(&t[2], 1), 73);
    CHECK(load32_le(got + 73) == height && got[77] == 0);
    place[67] = 2;
    CHECK(look(coins, "coins", place, sizeof place, got, sizeof got, &records) == SIZE_MAX);
    place[67] = 0;
    place[64] = 1;
    CHECK(look(coins, "coins", place, sizeof place, got, sizeof got, &records) == SIZE_MAX);

    // What the block spent, under its height with the highest byte first:
    // the coin of an earlier block as it was, and the coin that the block
    // made itself. There is such a record for every block.
    store32_be(place, height);
    CHECK(look(coins, "spent", place, 4, got, sizeof got, &records) == 2 * 78);
    CHECK(records == step->blocks);
    CHECK_BYTES(got, coin, 78);
    CHECK_BYTES(got + 78, transaction_output(&t[1], 1), 73);
    CHECK(load32_le(got + 78 + 73) == height && got[78 + 77] == 0);
    store32_le(place, height);
    CHECK(look(coins, "spent", place, 4, got, sizeof got, &records) == SIZE_MAX);
}

// A database that holds, after that block was applied, what is not what
// the block left: the block is not taken back, and nothing is changed.
static void test_changed_after(struct coins *coins, size_t s)
{
    const struct made *m = &made[coins_steps[s].block];
    const uint32_t height = m->block.header.height;
    struct transaction t[TRANSACTIONS_MAX];
    uint8_t spent[COINS_KEY_BYTES];
    uint8_t made_at[COINS_KEY_BYTES];
    uint8_t id[TRANSACTION_ID_BYTES];
    uint8_t at_height[4];
    struct coins_coin coin;
    struct seen before;

    CHECK(transactions_of(&m->block, t) == 3);
    const struct transaction_input input = transaction_input(&t[1], 0);

    coins_key(spent, input.id, input.index);
    transaction_id(id, &t[2]);
    coins_key(made_at, id, 0);
    store32_be(at_height, height);
    see(coins, &before);

    // No record of what the block spent.
    put.there = false;
    behind(coins, coins->spent, at_height, sizeof at_height, &put, &kept);
    CHECK(kept.there && kept.len == 2 * COINS_COIN_BYTES);
    CHECK(coins_undo(coins, &m->block, m->id) == COINS_FAILED);

    // A record of a coin less, of a coin more, and of more bytes than a
    // block spends at most.
    put = kept;
    put.len = COINS_COIN_BYTES;
    behind(coins, coins->spent, at_height, sizeof at_height, &put, nullptr);
    CHECK(coins_undo(coins, &m->block, m->id) == COINS_FAILED);
    put.len = 3 * COINS_COIN_BYTES;
    memset(put.bytes + 2 * COINS_COIN_BYTES, 0, COINS_COIN_BYTES);
    behind(coins, coins->spent, at_height, sizeof at_height, &put, nullptr);
    CHECK(coins_undo(coins, &m->block, m->id) == COINS_FAILED);
    memset(put.bytes + 2 * COINS_COIN_BYTES, 0, sizeof put.bytes - 2 * COINS_COIN_BYTES);
    put.len = COINS_SPENT_BYTES + 1;
    behind(coins, coins->spent, at_height, sizeof at_height, &put, nullptr);
    CHECK(coins_undo(coins, &m->block, m->id) == COINS_FAILED);
    // And of a byte more than there is from that memory to the end of
    // the coins, which lie right before memory that may not be touched.
    put.len = sizeof *coins - offsetof(struct coins, work) + 1;
    CHECK(put.len <= sizeof put.bytes);
    behind(coins, coins->spent, at_height, sizeof at_height, &put, nullptr);
    CHECK(coins_undo(coins, &m->block, m->id) == COINS_FAILED);

    // A record in which the coin that the block made and spent is one of
    // the block before.
    put = kept;
    CHECK(load32_le(put.bytes + COINS_COIN_BYTES + COINS_HEIGHT_AT) == height);
    store32_le(put.bytes + COINS_COIN_BYTES + COINS_HEIGHT_AT, height - 1);
    behind(coins, coins->spent, at_height, sizeof at_height, &put, nullptr);
    CHECK(coins_undo(coins, &m->block, m->id) == COINS_FAILED);
    behind(coins, coins->spent, at_height, sizeof at_height, &kept, nullptr);
    CHECK(seen_still(coins, &before));

    // A coin that the block made is not there.
    put.there = false;
    behind(coins, coins->unspent, made_at, sizeof made_at, &put, &kept);
    CHECK(kept.there);
    CHECK(coins_undo(coins, &m->block, m->id) == COINS_FAILED);
    behind(coins, coins->unspent, made_at, sizeof made_at, &kept, nullptr);

    // And the coin that it spent is there.
    behind(coins, coins->unspent, spent, sizeof spent, &kept, &kept_too);
    CHECK(!kept_too.there);
    CHECK(coins_undo(coins, &m->block, m->id) == COINS_FAILED);
    put.there = false;
    behind(coins, coins->unspent, spent, sizeof spent, &put, nullptr);
    CHECK(open_are(1));
    CHECK(seen_still(coins, &before));

    // A coin under the number after the last output of a transaction of
    // the block is none that the block made: the block is taken back, and
    // the coin is where it was.
    coins_key(made_at, id, t[2].outputs);
    behind(coins, coins->unspent, made_at, sizeof made_at, &kept, nullptr);
    CHECK(coins_undo(coins, &m->block, m->id) == COINS_DONE);
    CHECK(coins_get(coins, id, t[2].outputs, &coin) == COINS_DONE);
    CHECK(step_plain(coins, s) == COINS_DONE);
    behind(coins, coins->unspent, made_at, sizeof made_at, &put, nullptr);
    CHECK(seen_still(coins, &before));
}

void test_coins_parts(void)
{
    const size_t both = step_named("a coin spent, and one of its coins in the same block");
    struct check_piece held = check_piece(sizeof(struct coins), false);
    struct coins *coins = (struct coins *)held.at;
    struct transaction t[TRANSACTIONS_MAX];
    uint8_t id[TRANSACTION_ID_BYTES];
    uint8_t spent_coin[COINS_COIN_BYTES];
    char path[PLACE];
    struct seen last;

    stood.environments = 0;
    stood.transactions = 0;
    stood.cursors = 0;
    make();
    place_make(path);
    open_failing(coins, path);
    for (size_t s = 0; s < STEPS; s++) {
        if (s == both) {
            test_changed_before(coins, s, spent_coin);
        }
        step_failing(coins, s);
        if (s == both) {
            test_tables(coins, s, spent_coin);
            test_changed_after(coins, s);
        }
    }

    // What the last block of the model made is read.
    CHECK(transactions_of(&made[coins_steps[STEPS - 1].block].block, t) == 3);
    transaction_id(id, &t[0]);
    test_reading(coins, id, 0);

    // Closed, twice, the coins leave nothing open. They open again with
    // every call failing in its turn, and are what they were.
    see(coins, &last);
    coins_close(coins);
    CHECK(open_are(0));
    coins_close(coins);
    CHECK(open_are(0));
    open_failing(coins, path);
    CHECK(seen_still(coins, &last));
    coins_close(coins);
    CHECK(open_are(0));
    place_remove(path);
    unmake();
    check_piece_free(&held);
}
