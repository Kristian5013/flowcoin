// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "chain/coins.h"

#include "base/bytes.h"
#include "crypto/keccak.h"

#include <string.h>

// LMDB, by its own header.
#include "LMDB/libraries/liblmdb/lmdb.h"

// The database has three tables. The first, "coins", holds the coins:
// under the identifier of a transaction and the number of one of its
// outputs, the coin that the output is. The second, "spent", holds what a
// block spent, under the height of the block: the coins that the inputs of
// its transactions named, in the order of the transactions, for each
// transaction the outputs of all its coins and then, for each of them, the
// height and whether a block created it. The third, "state", holds where
// the coins stand, under the name "at": the number of the blocks and the
// two identifiers.
//
// The number of an output is written with its highest byte first where it
// is part of a key, and so is the height of a block: the keys of a table
// then stand in the order of the numbers. Every other number is written
// with its lowest byte first.

enum : size_t {
    COINS_KEY_BYTES = TRANSACTION_ID_BYTES + 4,
    // Where the height and the mark of a created coin lie in a coin, and
    // how many bytes the two are.
    COINS_HEIGHT_AT = TRANSACTION_OUTPUT_BYTES,
    COINS_CREATED_AT = TRANSACTION_OUTPUT_BYTES + 4,
    COINS_MADE_BYTES = COINS_COIN_BYTES - TRANSACTION_OUTPUT_BYTES,
    // Where the coins stand, as bytes, and the bytes of the name that
    // they stand under.
    COINS_STATE_BYTES = 4 + 2 * BLOCK_ID_BYTES,
    COINS_NAME_BYTES = 2,
    // Where the first transaction of a block lies: after the header and
    // the number of the transactions.
    COINS_FIRST_AT = BLOCK_HEADER_BYTES + 4,
};

static const char coins_unspent_named[] = "coins";
static const char coins_spent_named[] = "spent";
static const char coins_state_named[] = "state";

// The name of the digest of all coins: cSHAKE256 under it is a function of
// its own.
static const uint8_t coins_whole_named[] = "FlowCoin coins";

static MDB_val coins_bytes(void *bytes, size_t len)
{
    return (MDB_val){.mv_size = len, .mv_data = bytes};
}

static void coins_key(uint8_t key[static COINS_KEY_BYTES],
                      const uint8_t id[static TRANSACTION_ID_BYTES], uint32_t index)
{
    memcpy(key, id, TRANSACTION_ID_BYTES);
    store32_be(key + TRANSACTION_ID_BYTES, index);
}

bool coins_open(struct coins *coins, const char *directory, size_t room)
{
    MDB_env *environment = nullptr;
    MDB_txn *writing = nullptr;
    MDB_dbi unspent;
    MDB_dbi spent;
    MDB_dbi state;

    coins->environment = nullptr;
    if (mdb_env_create(&environment) != 0) {
        return false;
    }
    if (mdb_env_set_maxdbs(environment, 3) != 0 || mdb_env_set_mapsize(environment, room) != 0 ||
        mdb_env_open(environment, directory, 0, 0600) != 0 ||
        mdb_txn_begin(environment, nullptr, 0, &writing) != 0) {
        mdb_env_close(environment);
        return false;
    }
    if (mdb_dbi_open(writing, coins_unspent_named, MDB_CREATE, &unspent) != 0 ||
        mdb_dbi_open(writing, coins_spent_named, MDB_CREATE, &spent) != 0 ||
        mdb_dbi_open(writing, coins_state_named, MDB_CREATE, &state) != 0) {
        mdb_txn_abort(writing);
        mdb_env_close(environment);
        return false;
    }
    if (mdb_txn_commit(writing) != 0) {
        mdb_env_close(environment);
        return false;
    }
    coins->environment = environment;
    coins->unspent = unspent;
    coins->spent = spent;
    coins->state = state;
    return true;
}

void coins_close(struct coins *coins)
{
    if (coins->environment != nullptr) {
        mdb_env_close(coins->environment);
        coins->environment = nullptr;
    }
}

// The name that the state stands under, as bytes that a key may point to.
static MDB_val coins_state_key(uint8_t name[static COINS_NAME_BYTES])
{
    name[0] = 'a';
    name[1] = 't';
    return coins_bytes(name, COINS_NAME_BYTES);
}

// Reads where the coins stand, within a transaction of the database.
// Before the first block nothing is written, and they stand at nothing.
static bool coins_stand(MDB_txn *within, const struct coins *coins, struct coins_state *state)
{
    uint8_t name[COINS_NAME_BYTES];
    MDB_val key = coins_state_key(name);
    MDB_val held;
    const int found = mdb_get(within, coins->state, &key, &held);

    if (found == MDB_NOTFOUND) {
        *state = (struct coins_state){0};
        return true;
    }
    if (found != 0 || held.mv_size != COINS_STATE_BYTES) {
        return false;
    }
    const uint8_t *bytes = held.mv_data;

    state->blocks = load32_le(bytes);
    memcpy(state->first, bytes + 4, BLOCK_ID_BYTES);
    memcpy(state->last, bytes + 4 + BLOCK_ID_BYTES, BLOCK_ID_BYTES);
    return true;
}

// Writes where the coins stand.
static bool coins_stand_at(MDB_txn *within, const struct coins *coins,
                           const struct coins_state *state)
{
    uint8_t name[COINS_NAME_BYTES];
    uint8_t bytes[COINS_STATE_BYTES];
    MDB_val key = coins_state_key(name);
    MDB_val held = coins_bytes(bytes, sizeof bytes);

    store32_le(bytes, state->blocks);
    memcpy(bytes + 4, state->first, BLOCK_ID_BYTES);
    memcpy(bytes + 4 + BLOCK_ID_BYTES, state->last, BLOCK_ID_BYTES);
    return mdb_put(within, coins->state, &key, &held, 0) == 0;
}

bool coins_state(struct coins *coins, struct coins_state *state)
{
    MDB_txn *reading = nullptr;

    if (mdb_txn_begin(coins->environment, nullptr, MDB_RDONLY, &reading) != 0) {
        return false;
    }
    const bool read = coins_stand(reading, coins, state);

    mdb_txn_abort(reading);
    return read;
}

// A signature checked by the library of SQIsign.
static bool coins_verified(void *, const struct transaction *transaction, uint32_t at,
                           const uint8_t digest[static TRANSACTION_DIGEST_BYTES])
{
    return transaction_verify(transaction, at, digest);
}

// Makes the outputs of a transaction coins of a block of a height. No coin
// is there already: a transaction that creates coins has the height of its
// block, and any other spends a coin, which is gone once the transaction
// has stood in a block. So no two transactions of a chain have one
// identifier, and a database that holds such a coin is one that failed.
static bool coins_make(MDB_txn *within, const struct coins *coins,
                       const struct transaction *transaction, uint32_t height, bool created)
{
    uint8_t id[TRANSACTION_ID_BYTES];

    transaction_id(id, transaction);
    for (uint32_t i = 0; i < transaction->outputs; i++) {
        uint8_t place[COINS_KEY_BYTES];
        uint8_t coin[COINS_COIN_BYTES];
        MDB_val key = coins_bytes(place, sizeof place);
        MDB_val held = coins_bytes(coin, sizeof coin);

        coins_key(place, id, i);
        memcpy(coin, transaction_output(transaction, i), TRANSACTION_OUTPUT_BYTES);
        store32_le(coin + COINS_HEIGHT_AT, height);
        coin[COINS_CREATED_AT] = created;
        if (mdb_put(within, coins->unspent, &key, &held, MDB_NOOVERWRITE) != 0) {
            return false;
        }
    }
    return true;
}

// Takes the coins that the inputs of a transaction name, and writes them
// to `spent`: the outputs of all of them, and after those the height and
// the mark of each. A coin that is not there, that is younger than its
// input says, or that a block created fewer than COINS_MATURITY blocks
// before this one, refuses the block.
static enum coins_result coins_take(MDB_txn *within, const struct coins *coins,
                                    const struct transaction *transaction, uint32_t height,
                                    uint8_t *spent)
{
    uint8_t *made = spent + (size_t)transaction->inputs * TRANSACTION_OUTPUT_BYTES;

    for (uint32_t i = 0; i < transaction->inputs; i++) {
        const struct transaction_input input = transaction_input(transaction, i);
        uint8_t place[COINS_KEY_BYTES];
        MDB_val key = coins_bytes(place, sizeof place);
        MDB_val held;

        coins_key(place, input.id, input.index);
        const int found = mdb_get(within, coins->unspent, &key, &held);

        if (found == MDB_NOTFOUND) {
            return COINS_REFUSED;
        }
        if (found != 0 || held.mv_size != COINS_COIN_BYTES) {
            return COINS_FAILED;
        }
        const uint8_t *coin = held.mv_data;
        const uint32_t of_height = load32_le(coin + COINS_HEIGHT_AT);

        // No coin is of a block above the one that spends it.
        if (of_height > height) {
            return COINS_FAILED;
        }
        const uint32_t age = height - of_height;

        if (age < input.age || (coin[COINS_CREATED_AT] != 0 && age < COINS_MATURITY)) {
            return COINS_REFUSED;
        }
        // What the database returned is its own memory, which the next
        // change of a table may move.
        memcpy(spent + (size_t)i * TRANSACTION_OUTPUT_BYTES, coin, TRANSACTION_OUTPUT_BYTES);
        memcpy(made + (size_t)i * COINS_MADE_BYTES, coin + COINS_HEIGHT_AT, COINS_MADE_BYTES);
        if (mdb_del(within, coins->unspent, &key, nullptr) != 0) {
            return COINS_FAILED;
        }
    }
    return COINS_DONE;
}

// Applies a block within a transaction of the database: its transactions,
// what they spent, which is kept under the height of the block for the day
// when the block is taken back, and where the coins then stand. `state`
// is where they stand before it.
static enum coins_result coins_applied(MDB_txn *within, struct coins *coins,
                                       const struct block *block,
                                       const uint8_t id[static BLOCK_ID_BYTES],
                                       struct coins_state *state, coins_verify *verify,
                                       void *context)
{
    const uint32_t height = block->header.height;
    const uint8_t *at = block->first;
    size_t left = block->len - COINS_FIRST_AT;
    uint8_t *spent = coins->work;
    struct transaction first = {0};
    uint64_t fees = 0;
    uint8_t place[4];

    // A block has the transaction that creates its coins.
    if (block->count == 0) {
        return COINS_REFUSED;
    }
    for (uint32_t i = 0; i < block->count; i++) {
        const size_t taken = transaction_next(at, left);
        struct transaction transaction;
        uint8_t digest[TRANSACTION_DIGEST_BYTES];
        uint64_t fee;

        // What block_read() has read is a transaction again.
        if (!transaction_read(&transaction, at, taken)) {
            return COINS_REFUSED;
        }
        at += taken;
        left -= taken;
        // The first creates coins, and what it may pay is known when the
        // others have left their fees.
        if (i == 0) {
            first = transaction;
            continue;
        }
        if (transaction.inputs > (size_t)(coins->work + sizeof coins->work - spent) /
                                     COINS_COIN_BYTES) {
            return COINS_REFUSED;
        }
        const enum coins_result took = coins_take(within, coins, &transaction, height, spent);

        if (took != COINS_DONE) {
            return took;
        }
        if (!transaction_spends(&transaction, spent, &fee)) {
            return COINS_REFUSED;
        }
        // The transactions of a block leave no more over than all the
        // coins that there will be. A database whose coins hold more has
        // failed, and nothing here adds up to more than 64 bits count.
        if (fee > BLOCK_COINS_ALL - fees) {
            return COINS_FAILED;
        }
        fees += fee;
        // A chain is named by its first block. That block itself spends
        // nothing, for there is no coin before it, so no signature is
        // asked for while the chain has no name.
        transaction_signed(digest, &transaction, spent, state->first);
        for (uint32_t k = 0; k < transaction.signatures; k++) {
            if (!verify(context, &transaction, k, digest)) {
                return COINS_REFUSED;
            }
        }
        if (!coins_make(within, coins, &transaction, height, false)) {
            return COINS_FAILED;
        }
        spent += (size_t)transaction.inputs * COINS_COIN_BYTES;
    }

    // The tenth of whoever found the block, and the fees.
    if (first.paid > block_coins_found(height) + fees) {
        return COINS_REFUSED;
    }
    MDB_val key = coins_bytes(place, sizeof place);
    MDB_val held = coins_bytes(coins->work, (size_t)(spent - coins->work));

    store32_be(place, height);
    if (mdb_put(within, coins->spent, &key, &held, MDB_NOOVERWRITE) != 0 ||
        !coins_make(within, coins, &first, height, true)) {
        return COINS_FAILED;
    }
    // The block is the last now, and the first where none came before.
    if (state->blocks == 0) {
        memcpy(state->first, id, BLOCK_ID_BYTES);
    }
    memcpy(state->last, id, BLOCK_ID_BYTES);
    state->blocks++;
    return coins_stand_at(within, coins, state) ? COINS_DONE : COINS_FAILED;
}

enum coins_result coins_apply(struct coins *coins, const struct block *block,
                              const uint8_t id[static BLOCK_ID_BYTES], coins_verify *verify,
                              void *context)
{
    MDB_txn *writing = nullptr;
    struct coins_state state;

    if (mdb_txn_begin(coins->environment, nullptr, 0, &writing) != 0) {
        return COINS_FAILED;
    }
    enum coins_result result = COINS_FAILED;

    if (coins_stand(writing, coins, &state)) {
        // The next block: of the height that the blocks before it come
        // to, and after the first, the one that follows the last.
        const bool next =
            block->header.height == state.blocks &&
            (state.blocks == 0 || memcmp(block->header.previous, state.last, BLOCK_ID_BYTES) == 0);

        result = !next ? COINS_REFUSED
                       : coins_applied(writing, coins, block, id, &state,
                                       verify != nullptr ? verify : coins_verified, context);
    }
    if (result != COINS_DONE) {
        mdb_txn_abort(writing);
        return result;
    }
    return mdb_txn_commit(writing) == 0 ? COINS_DONE : COINS_FAILED;
}

// Takes the transactions of a block back within a transaction of the
// database: `spent` is what the block spent, `spent_len` bytes. The coins
// that its transactions made go, but for those that a later one of them
// spent, which are not there. The coins that it spent come back, but for
// those that it made itself, which are of its own height.
static bool coins_undone(MDB_txn *within, const struct coins *coins, const struct block *block,
                         const uint8_t *spent, size_t spent_len)
{
    const uint32_t height = block->header.height;
    const uint8_t *at = block->first;
    size_t left = block->len - COINS_FIRST_AT;
    uint64_t made = 0;
    uint64_t met = 0;

    for (uint32_t i = 0; i < block->count; i++) {
        const size_t taken = transaction_next(at, left);
        struct transaction transaction;
        uint8_t id[TRANSACTION_ID_BYTES];

        if (!transaction_read(&transaction, at, taken)) {
            return false;
        }
        at += taken;
        left -= taken;
        transaction_id(id, &transaction);
        for (uint32_t o = 0; o < transaction.outputs; o++) {
            uint8_t place[COINS_KEY_BYTES];
            MDB_val key = coins_bytes(place, sizeof place);

            coins_key(place, id, o);
            const int deleted = mdb_del(within, coins->unspent, &key, nullptr);

            if (deleted != 0 && deleted != MDB_NOTFOUND) {
                return false;
            }
            met += deleted == 0;
        }
        made += transaction.outputs;

        // What this transaction spent stands next in what the block
        // spent, and is not more than is left of that.
        const size_t taken_len = (size_t)transaction.inputs * COINS_COIN_BYTES;

        if (taken_len > spent_len) {
            return false;
        }
        const uint8_t *of = spent + (size_t)transaction.inputs * TRANSACTION_OUTPUT_BYTES;

        for (uint32_t n = 0; n < transaction.inputs; n++) {
            const struct transaction_input input = transaction_input(&transaction, n);
            uint8_t place[COINS_KEY_BYTES];
            uint8_t coin[COINS_COIN_BYTES];
            MDB_val key = coins_bytes(place, sizeof place);
            MDB_val held = coins_bytes(coin, sizeof coin);

            memcpy(coin, spent + (size_t)n * TRANSACTION_OUTPUT_BYTES, TRANSACTION_OUTPUT_BYTES);
            memcpy(coin + COINS_HEIGHT_AT, of + (size_t)n * COINS_MADE_BYTES, COINS_MADE_BYTES);
            if (load32_le(coin + COINS_HEIGHT_AT) == height) {
                met++;
                continue;
            }
            coins_key(place, input.id, input.index);
            if (mdb_put(within, coins->unspent, &key, &held, MDB_NOOVERWRITE) != 0) {
                return false;
            }
        }
        spent += taken_len;
        spent_len -= taken_len;
    }
    // Everything that the block spent was looked at, and every coin that
    // it made was met: it was there, or the block spent it.
    return spent_len == 0 && met == made;
}

enum coins_result coins_undo(struct coins *coins, const struct block *block,
                             const uint8_t id[static BLOCK_ID_BYTES])
{
    MDB_txn *writing = nullptr;
    struct coins_state state;
    uint8_t place[4];
    MDB_val key = coins_bytes(place, sizeof place);
    MDB_val held;

    if (mdb_txn_begin(coins->environment, nullptr, 0, &writing) != 0) {
        return COINS_FAILED;
    }
    enum coins_result result = COINS_FAILED;

    if (coins_stand(writing, coins, &state)) {
        const bool last = state.blocks != 0 && block->header.height == state.blocks - 1 &&
                          memcmp(id, state.last, BLOCK_ID_BYTES) == 0;

        result = last ? COINS_DONE : COINS_REFUSED;
    }
    if (result == COINS_DONE) {
        store32_be(place, block->header.height);
        // What the block spent is the memory of the database, which a
        // change of the coins may move: it is taken out of it first.
        if (mdb_get(writing, coins->spent, &key, &held) != 0 ||
            held.mv_size > sizeof coins->work) {
            result = COINS_FAILED;
        } else {
            const size_t spent_len = held.mv_size;

            memcpy(coins->work, held.mv_data, spent_len);
            state.blocks--;
            if (state.blocks == 0) {
                state = (struct coins_state){0};
            } else {
                memcpy(state.last, block->header.previous, BLOCK_ID_BYTES);
            }
            if (!coins_undone(writing, coins, block, coins->work, spent_len) ||
                mdb_del(writing, coins->spent, &key, nullptr) != 0 ||
                !coins_stand_at(writing, coins, &state)) {
                result = COINS_FAILED;
            }
        }
    }
    if (result != COINS_DONE) {
        mdb_txn_abort(writing);
        return result;
    }
    return mdb_txn_commit(writing) == 0 ? COINS_DONE : COINS_FAILED;
}

enum coins_result coins_get(struct coins *coins, const uint8_t id[static TRANSACTION_ID_BYTES],
                            uint32_t index, struct coins_coin *coin)
{
    MDB_txn *reading = nullptr;
    uint8_t place[COINS_KEY_BYTES];
    MDB_val key = coins_bytes(place, sizeof place);
    MDB_val held;

    if (mdb_txn_begin(coins->environment, nullptr, MDB_RDONLY, &reading) != 0) {
        return COINS_FAILED;
    }
    coins_key(place, id, index);
    const int found = mdb_get(reading, coins->unspent, &key, &held);
    enum coins_result result = COINS_FAILED;

    if (found == MDB_NOTFOUND) {
        result = COINS_REFUSED;
    } else if (found == 0 && held.mv_size == COINS_COIN_BYTES) {
        const uint8_t *bytes = held.mv_data;

        memcpy(coin->output, bytes, TRANSACTION_OUTPUT_BYTES);
        coin->height = load32_le(bytes + COINS_HEIGHT_AT);
        coin->created = bytes[COINS_CREATED_AT] != 0;
        result = COINS_DONE;
    }
    mdb_txn_abort(reading);
    return result;
}

bool coins_whole(struct coins *coins, uint64_t *count,
                 uint8_t digest[static TRANSACTION_DIGEST_BYTES])
{
    MDB_txn *reading = nullptr;
    MDB_cursor *cursor = nullptr;
    struct keccak sponge;
    MDB_val key;
    MDB_val held;
    uint64_t counted = 0;
    int next;

    if (mdb_txn_begin(coins->environment, nullptr, MDB_RDONLY, &reading) != 0) {
        return false;
    }
    if (mdb_cursor_open(reading, coins->unspent, &cursor) != 0) {
        mdb_txn_abort(reading);
        return false;
    }
    // Every coin after its place, in the order of the places, up to one
    // that is no coin.
    cshake256_init(&sponge, coins_whole_named, sizeof coins_whole_named - 1);
    while ((next = mdb_cursor_get(cursor, &key, &held, MDB_NEXT)) == 0) {
        if (key.mv_size != COINS_KEY_BYTES || held.mv_size != COINS_COIN_BYTES) {
            break;
        }
        keccak_absorb(&sponge, key.mv_data, COINS_KEY_BYTES);
        keccak_absorb(&sponge, held.mv_data, COINS_COIN_BYTES);
        counted++;
    }
    mdb_cursor_close(cursor);
    mdb_txn_abort(reading);
    // All of them were read where the database said at the end that
    // there is no other.
    if (next != MDB_NOTFOUND) {
        return false;
    }
    keccak_squeeze(&sponge, digest, TRANSACTION_DIGEST_BYTES);
    *count = counted;
    return true;
}
