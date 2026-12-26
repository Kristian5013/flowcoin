// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "chain/block.h"

#include "base/bytes.h"
#include "chain/work.h"
#include "crypto/keccak.h"
#include "test/block/vectors.h"
#include "test/check.h"
#include "test/suites.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

enum : size_t {
    HEADERS = COUNT(block_header_vectors),
    TREES = COUNT(block_tree_vectors),
    CASES = COUNT(block_cases),
    // Where the parts of a header lie, how long one is, and where the
    // first transaction of a block lies: the numbers that block.h
    // describes a block by, written here once more.
    HEIGHT_AT = 4,
    PREVIOUS_AT = 8,
    TIME_AT = 72,
    TARGET_AT = 80,
    TRANSACTIONS_AT = 84,
    WITNESSES_AT = 148,
    NONCE_AT = 212,
    HEADER = 228,
    FIRST_AT = 232,
    DIGEST = 64,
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

// What joins two digests of a tree, by the words of block.h: cSHAKE256
// under the name of a tree, over the one and then the other.
static void joined(uint8_t to[static DIGEST], const uint8_t *left, const uint8_t *right)
{
    static const uint8_t name[] = "FlowCoin tree";
    struct keccak sponge;

    cshake256_init(&sponge, name, sizeof name - 1);
    keccak_absorb(&sponge, left, DIGEST);
    keccak_absorb(&sponge, right, DIGEST);
    keccak_squeeze(&sponge, to, DIGEST);
}

// Leaf n of the trees of the tests, as vectors.py makes it.
static void leaf(uint8_t to[static DIGEST], uint32_t n)
{
    static const char label[] = "FlowCoin block test leaf";
    uint8_t named[sizeof label - 1 + 4];

    memcpy(named, label, sizeof label - 1);
    store32_le(named + sizeof label - 1, n);
    shake256(to, DIGEST, named, sizeof named);
}

// The headers of the model: what is written, what is read, the
// identifier, and whether the work is proved.
static void test_headers(void)
{
    for (size_t v = 0; v < HEADERS; v++) {
        const struct block_header_vector *vector = &block_header_vectors[v];
        const unsigned long failures = check_failures;
        uint8_t previous[DIGEST];
        uint8_t transactions[DIGEST];
        uint8_t witnesses[DIGEST];
        uint8_t nonce[BLOCK_NONCE_BYTES];
        uint8_t expected[HEADER];
        uint8_t expected_id[DIGEST];
        uint8_t header[HEADER + GUARD];
        uint8_t id[DIGEST + GUARD];
        uint8_t changed[DIGEST];

        CHECK(unhex(previous, sizeof previous, vector->previous) == sizeof previous);
        CHECK(unhex(transactions, sizeof transactions, vector->transactions) ==
              sizeof transactions);
        CHECK(unhex(witnesses, sizeof witnesses, vector->witnesses) == sizeof witnesses);
        CHECK(unhex(nonce, sizeof nonce, vector->nonce) == sizeof nonce);
        CHECK(unhex(expected, sizeof expected, vector->header) == sizeof expected);
        CHECK(unhex(expected_id, sizeof expected_id, vector->id) == sizeof expected_id);

        // A header is written of the one version that there is. One of
        // another is that with its first number changed.
        memset(header, UNWRITTEN, sizeof header);
        block_write_header(header, vector->height, previous, vector->time, vector->target,
                           transactions, witnesses, nonce);
        CHECK(unwritten(header + HEADER, GUARD));
        CHECK(load32_le(header) == 1);
        store32_le(header, vector->version);
        CHECK_BYTES(header, expected, sizeof expected);

        const struct block_header parts = block_header(header);

        CHECK(parts.height == vector->height && parts.time == vector->time &&
              parts.target == vector->target);
        CHECK(parts.previous == header + PREVIOUS_AT &&
              parts.transactions == header + TRANSACTIONS_AT &&
              parts.witnesses == header + WITNESSES_AT && parts.nonce == header + NONCE_AT);

        memset(id, UNWRITTEN, sizeof id);
        block_id(id, header);
        CHECK(unwritten(id + DIGEST, GUARD));
        CHECK_BYTES(id, expected_id, sizeof expected_id);
        CHECK(block_proved(header) == vector->proved);
        // What is proved is of this version, and at most its target.
        CHECK(!vector->proved || (vector->version == 1 && work_proves(id, vector->target)));

        // Every byte of a header is part of its identifier.
        for (size_t at = 0; at < HEADER; at++) {
            header[at] ^= 0x20;
            block_id(changed, header);
            CHECK(memcmp(changed, expected_id, sizeof changed) != 0);
            header[at] ^= 0x20;
        }
        // And no byte beside it is read: memory that may not be touched
        // lies behind the header, and then before it.
        for (int before = 0; before < 2; before++) {
            struct check_piece piece = check_piece(HEADER, before != 0);

            memcpy(piece.at, expected, HEADER);
            block_id(changed, piece.at);
            CHECK_BYTES(changed, expected_id, sizeof changed);
            CHECK(block_proved(piece.at) == vector->proved);
            CHECK(block_header(piece.at).nonce == piece.at + NONCE_AT);
            CHECK(block_header(piece.at).time == vector->time);
            check_piece_free(&piece);
        }
        if (check_failures != failures) {
            printf("  in header %zu\n", v);
        }
    }
    // The numbers of block.h, written here once more.
    CHECK(BLOCK_VERSION == 1 && BLOCK_ID_BYTES == 64 && BLOCK_NONCE_BYTES == 16 &&
          BLOCK_HEADER_BYTES == 228 && BLOCK_BYTES_MAX == 4194304 &&
          BLOCK_IDENTIFIED_MAX == 1048576);
    CHECK(BLOCK_HALVING == 210000 && BLOCK_COINS == UINT64_C(5000000000));
}

static void run_root_of_none(void *argument)
{
    struct block_tree tree;
    uint8_t root[DIGEST];

    (void)argument;
    block_tree_begin(&tree);
    block_tree_root(root, &tree);
}

static void run_add(void *argument)
{
    const uint8_t digest[DIGEST] = {0};

    block_tree_add(argument, digest);
}

// The roots of the model, and the places of a tree that so few leaves do
// not reach.
static void test_trees(void)
{
    // The tree lies up against memory that may not be touched: a digest
    // that is kept beyond its last place ends the tests.
    struct check_piece piece = check_piece(sizeof(struct block_tree), false);
    struct block_tree *tree = (struct block_tree *)(void *)piece.at;
    uint8_t expected[DIGEST];
    uint8_t root[DIGEST + GUARD];
    uint8_t digest[DIGEST];
    uint8_t other[DIGEST];
    size_t seen = 0;
    uint32_t added = 0;

    // One tree that grows: its root after every number of leaves that
    // the model has the answer for, asked for twice.
    block_tree_begin(tree);
    while (seen < TREES) {
        leaf(digest, added);
        block_tree_add(tree, digest);
        added++;
        CHECK(tree->leaves == added);
        if (block_tree_vectors[seen].leaves != added) {
            continue;
        }
        CHECK(unhex(expected, sizeof expected, block_tree_vectors[seen].root) ==
              sizeof expected);
        for (int again = 0; again < 2; again++) {
            memset(root, UNWRITTEN, sizeof root);
            block_tree_root(root, tree);
            CHECK(unwritten(root + DIGEST, GUARD));
            CHECK_BYTES(root, expected, sizeof expected);
        }
        seen++;
    }
    CHECK(added == 1000);

    // A tree that is begun again holds nothing of the one before it.
    for (size_t v = 0; v < TREES && block_tree_vectors[v].leaves <= 65; v++) {
        block_tree_begin(tree);
        CHECK(tree->leaves == 0);
        for (uint32_t n = 0; n < block_tree_vectors[v].leaves; n++) {
            leaf(digest, n);
            block_tree_add(tree, digest);
        }
        block_tree_root(root, tree);
        CHECK(unhex(expected, sizeof expected, block_tree_vectors[v].root) == sizeof expected);
        CHECK_BYTES(root, expected, sizeof expected);
    }
    // One leaf is its own root, and two are joined, the first on the left.
    block_tree_begin(tree);
    leaf(digest, 0);
    block_tree_add(tree, digest);
    block_tree_root(root, tree);
    CHECK_BYTES(root, digest, sizeof digest);
    leaf(other, 1);
    block_tree_add(tree, other);
    block_tree_root(root, tree);
    joined(expected, digest, other);
    CHECK_BYTES(root, expected, sizeof expected);
    joined(expected, other, digest);
    CHECK(memcmp(root, expected, sizeof expected) != 0);

    // The high places, which leaves reach after millions of them: a tree
    // is put together as block.h says that one is kept. A leaf that comes
    // to 2^31 - 1 others is joined with what waits in every place below
    // the last, from the lowest up, and the result waits in the last.
    for (uint32_t level = 0; level < 32; level++) {
        leaf(tree->kept[level], 1000 + level);
    }
    tree->leaves = 0x7fffffff;
    leaf(digest, 2000);
    memcpy(expected, digest, sizeof expected);
    for (uint32_t level = 0; level < 31; level++) {
        joined(expected, tree->kept[level], expected);
    }
    block_tree_add(tree, digest);
    CHECK(tree->leaves == 0x80000000);
    CHECK_BYTES(tree->kept[31], expected, sizeof expected);
    block_tree_root(root, tree);
    CHECK_BYTES(root, expected, sizeof expected);

    // The root of a tree with something in every place, and of one with
    // something in three of them: what waits lowest is on the right of
    // what waits above it.
    for (uint32_t level = 0; level < 32; level++) {
        leaf(tree->kept[level], 3000 + level);
    }
    tree->leaves = 0xffffffff;
    memcpy(expected, tree->kept[0], sizeof expected);
    for (uint32_t level = 1; level < 32; level++) {
        joined(expected, tree->kept[level], expected);
    }
    block_tree_root(root, tree);
    CHECK_BYTES(root, expected, sizeof expected);
    tree->leaves = 0x80000021;
    joined(expected, tree->kept[5], tree->kept[0]);
    joined(expected, tree->kept[31], expected);
    block_tree_root(root, tree);
    CHECK_BYTES(root, expected, sizeof expected);
    tree->leaves = 0x80000000;
    block_tree_root(root, tree);
    CHECK_BYTES(root, tree->kept[31], DIGEST);

    // A tree takes fewer than 2^32 leaves, and one without a leaf has no
    // root: an assertion stops the leaf too many, and the question.
    tree->leaves = 0xfffffffe;
    CHECK(!check_aborts(run_add, tree));
    block_tree_add(tree, digest);
    CHECK(tree->leaves == 0xffffffff);
    CHECK_BYTES(tree->kept[0], digest, sizeof digest);
    CHECK(check_aborts(run_add, tree));
    CHECK(check_aborts(run_root_of_none, nullptr));
    check_piece_free(&piece);
}

// How many bytes a case is, and the bytes.
static size_t case_len(const struct block_case *vector)
{
    size_t len = 0;

    for (size_t p = 0; p < BLOCK_CASE_PIECES; p++) {
        if (vector->pieces[p].bytes != nullptr) {
            len += strlen(vector->pieces[p].bytes) / 2 + vector->pieces[p].filled;
        }
    }
    return len;
}

static void case_write(uint8_t *to, const struct block_case *vector)
{
    for (size_t p = 0; p < BLOCK_CASE_PIECES; p++) {
        const struct block_piece *piece = &vector->pieces[p];

        if (piece->bytes == nullptr) {
            continue;
        }
        const size_t len = strlen(piece->bytes) / 2;

        CHECK(unhex(to, len, piece->bytes) == len);
        fill_pattern(to + len, piece->filled);
        to += len + piece->filled;
    }
}

// Whether the bytes are read as a block. What is none leaves what it was
// to be read into as it was.
static bool reads_at(struct block *block, const uint8_t *bytes, size_t len)
{
    struct block before;

    memset(block, UNWRITTEN, sizeof *block);
    memcpy(&before, block, sizeof before);
    if (block_read(block, bytes, len)) {
        return true;
    }
    CHECK(memcmp(block, &before, sizeof before) == 0);
    return false;
}

// The same of bytes that end where the process may not read: a read past
// their end ends the tests.
static bool reads(const uint8_t *bytes, size_t len)
{
    struct check_piece piece = check_piece(len, false);
    struct block block;
    bool read;

    if (len != 0) {
        memcpy(piece.at, bytes, len);
    }
    read = reads_at(&block, piece.at, len);
    check_piece_free(&piece);
    return read;
}

// The cases of the model as their bytes, each in memory of its own that
// ends where the process may not read.
struct made {
    struct check_piece piece;
    size_t len;
};

static struct made made[CASES];

static void make(void)
{
    for (size_t c = 0; c < CASES; c++) {
        made[c].len = case_len(&block_cases[c]);
        CHECK(made[c].len <= BLOCK_CASE_BYTES);
        made[c].piece = check_piece(made[c].len, false);
        case_write(made[c].piece.at, &block_cases[c]);
    }
}

static void unmake(void)
{
    for (size_t c = 0; c < CASES; c++) {
        check_piece_free(&made[c].piece);
    }
}

static size_t case_named(const char *name)
{
    for (size_t c = 0; c < CASES; c++) {
        if (strcmp(block_cases[c].name, name) == 0) {
            return c;
        }
    }
    CHECK(false);
    return 0;
}

// What a block of the model is read as.
static void check_block(const struct block_case *vector, const uint8_t *bytes, size_t len,
                        const struct block *block)
{
    uint8_t expected[DIGEST];
    uint8_t id[DIGEST];
    uint8_t digest[DIGEST];
    struct block_tree ids;
    struct block_tree wholes;
    const uint8_t *at = block->first;
    size_t left = len - FIRST_AT;

    CHECK(block->count == vector->count && load32_le(bytes + HEADER) == vector->count);
    CHECK(block->first == bytes + FIRST_AT && block->len == len);
    CHECK(block->header.height == load32_le(bytes + HEIGHT_AT));
    CHECK(block->header.previous == bytes + PREVIOUS_AT);
    CHECK(block->header.time == load64_le(bytes + TIME_AT));
    CHECK(block->header.target == load32_le(bytes + TARGET_AT));
    CHECK(block->header.transactions == bytes + TRANSACTIONS_AT);
    CHECK(block->header.witnesses == bytes + WITNESSES_AT);
    CHECK(block->header.nonce == bytes + NONCE_AT);
    block_id(id, bytes);
    CHECK(unhex(expected, sizeof expected, vector->id) == sizeof expected);
    CHECK_BYTES(id, expected, sizeof expected);
    CHECK(block_proved(bytes));

    // Its transactions follow one another to its end. The first creates
    // coins and no other does, and the roots of the header are theirs.
    block_tree_begin(&ids);
    block_tree_begin(&wholes);
    for (uint32_t n = 0; n < block->count; n++) {
        const size_t taken = transaction_next(at, left);
        struct transaction transaction;

        CHECK(taken != 0);
        if (taken == 0 || !transaction_read(&transaction, at, taken)) {
            CHECK(false);
            return;
        }
        CHECK(transaction_creates(&transaction) == (n == 0));
        CHECK(transaction.height <= block->header.height);
        transaction_id(digest, &transaction);
        block_tree_add(&ids, digest);
        transaction_whole(digest, &transaction);
        block_tree_add(&wholes, digest);
        at += taken;
        left -= taken;
    }
    CHECK(left == 0);
    block_tree_root(digest, &ids);
    CHECK_BYTES(digest, block->header.transactions, sizeof digest);
    block_tree_root(digest, &wholes);
    CHECK_BYTES(digest, block->header.witnesses, sizeof digest);
}

// The cases of the model: which bytes are a block, and what one is read
// as.
static void test_cases(void)
{
    size_t blocks = 0;

    for (size_t c = 0; c < CASES; c++) {
        const struct block_case *vector = &block_cases[c];
        const unsigned long failures = check_failures;
        struct block block;

        CHECK(reads_at(&block, made[c].piece.at, made[c].len) == vector->is_block);
        if (vector->is_block && check_failures == failures) {
            check_block(vector, made[c].piece.at, made[c].len, &block);
            blocks++;
        }
        if (check_failures != failures) {
            printf("  in the case \"%s\"\n", vector->name);
        }
    }
    CHECK(blocks > 20 && CASES - blocks > 30);
}

// A block that is cut short, or has a byte after it, is none.
static void test_lengths(void)
{
    static uint8_t longer[BLOCK_CASE_BYTES + 1];
    const size_t whole[] = {case_named("one"), case_named("three"),
                            case_named("the highest numbers")};

    // Every length below that of a block.
    for (size_t n = 0; n < COUNT(whole); n++) {
        const struct made *m = &made[whole[n]];

        for (size_t len = 0; len < m->len; len++) {
            CHECK(!reads(m->piece.at, len));
        }
    }
    // A byte less and a byte more, of every block.
    for (size_t c = 0; c < CASES; c++) {
        const struct made *m = &made[c];

        if (!block_cases[c].is_block) {
            continue;
        }
        CHECK(reads(m->piece.at, m->len));
        CHECK(!reads(m->piece.at, m->len - 1));
        memcpy(longer, m->piece.at, m->len);
        longer[m->len] = 0;
        CHECK(!reads(longer, m->len + 1));
        longer[m->len] = 1;
        CHECK(!reads(longer, m->len + 1));
    }
}

// What a block says of itself is all looked at, and nothing else is.
static void test_changed(void)
{
    for (size_t c = 0; c < CASES; c++) {
        const struct made *m = &made[c];
        const unsigned long failures = check_failures;
        uint8_t *bytes = m->piece.at;
        struct block block;
        uint8_t id[DIGEST];
        uint8_t changed[DIGEST];
        size_t tried = 0;

        if (!block_cases[c].is_block) {
            continue;
        }
        // A bit of any byte that is the version, the height, a root, the
        // number of the transactions or a transaction: no block. Of a
        // long block the bytes at the start of the transactions are
        // tried, then one in a thousand, then the last.
        for (size_t at = 0; at < m->len; tried++) {
            bytes[at] ^= (uint8_t)(1 << at % 8);
            CHECK(!reads_at(&block, bytes, m->len));
            bytes[at] ^= (uint8_t)(1 << at % 8);
            at = at + 1 == PREVIOUS_AT ? TRANSACTIONS_AT
                 : at + 1 == NONCE_AT ? HEADER
                 : m->len <= 4096 || at < HEADER + 600 || at >= m->len - 2 ? at + 1
                 : at + 997 < m->len - 1 ? at + 997 : m->len - 1;
        }
        CHECK(tried >= (m->len <= 4096 ? m->len - 92 : 800));
        CHECK(reads_at(&block, bytes, m->len));

        // The block before it, the time and the nonce are for whoever has
        // the chain to look at: with another of them the bytes are a
        // block still, where nearly every identifier proves the work, and
        // one with another identifier.
        if (load32_le(bytes + TARGET_AT) != EASY) {
            continue;
        }
        block_id(id, bytes);
        for (size_t at = PREVIOUS_AT; at < HEADER; at++) {
            if (at >= TARGET_AT && at < NONCE_AT) {
                continue;
            }
            bytes[at] ^= 0x80;
            CHECK(reads_at(&block, bytes, m->len));
            block_id(changed, bytes);
            CHECK(memcmp(changed, id, sizeof id) != 0);
            bytes[at] ^= 0x80;
        }
        if (check_failures != failures) {
            printf("  in the case \"%s\"\n", block_cases[c].name);
        }
    }
}

// Every block of the model written again by the functions that write,
// into memory that holds other bytes: the same bytes, and none beside
// them.
static void test_written(void)
{
    static uint8_t written[BLOCK_CASE_BYTES + GUARD];

    for (size_t c = 0; c < CASES; c++) {
        const struct made *m = &made[c];
        struct block block;
        uint8_t *first;

        if (!block_cases[c].is_block || !reads_at(&block, m->piece.at, m->len)) {
            continue;
        }
        memset(written, UNWRITTEN, sizeof written);
        block_write_header(written, block.header.height, block.header.previous,
                           block.header.time, block.header.target, block.header.transactions,
                           block.header.witnesses, block.header.nonce);
        CHECK(unwritten(written + HEADER, GUARD));
        first = block_write_count(written, block.count);
        CHECK(first == written + FIRST_AT);
        CHECK(unwritten(first, GUARD));
        memcpy(first, block.first, m->len - FIRST_AT);
        CHECK_BYTES(written, m->piece.at, m->len);
    }
}

// The new coins of a block.
static void test_new_coins(void)
{
    uint64_t all = 0;
    uint64_t found = 0;

    for (size_t v = 0; v < COUNT(block_coins_vectors); v++) {
        const struct block_coins_vector *vector = &block_coins_vectors[v];

        CHECK(block_coins(vector->height) == vector->coins);
        CHECK(block_coins_found(vector->height) == vector->found);
    }
    // The first block has none, and the blocks after it fifty coins, of
    // which five are for whoever found the block.
    CHECK(block_coins(0) == 0 && block_coins_found(0) == 0);
    CHECK(block_coins(1) == UINT64_C(5000000000) && block_coins_found(1) == 500000000);
    CHECK(block_coins(209999) == UINT64_C(5000000000) &&
          block_coins(210000) == UINT64_C(2500000000));
    // All the coins that there will be: every 210 000 blocks have the
    // coins of the first of them, but for the first block of all, and
    // the blocks from 13 440 000 on have none.
    for (uint32_t period = 0; period < 64; period++) {
        all += 210000 * block_coins(period * 210000 + 1);
        found += 210000 * block_coins_found(period * 210000 + 1);
    }
    CHECK(all - block_coins(1) == block_coins_all);
    CHECK(found - block_coins_found(1) == block_coins_all_found);
    CHECK(block_coins_all == UINT64_C(2099994997690000));
    CHECK(BLOCK_COINS_ALL == block_coins_all);
    // The last block that has a coin, and the first that has none.
    CHECK(block_coins(6929999) == 1 && block_coins(6930000) == 0);
    for (uint32_t height = 13440000 - 2; height < 13440000 + 2; height++) {
        CHECK(block_coins(height) == 0 && block_coins_found(height) == 0);
    }
    CHECK(block_coins(UINT32_MAX) == 0);
}

// A block that the tests make themselves, of a size that the model has
// no bytes for.
enum : size_t {
    // The most bytes of a block, and those of the transactions that the
    // largest one is made of: one that creates coins with an output, and
    // transactions of one input and no output, whose witness is a
    // program and items of 4096 bytes each, but for the last, whose
    // witness takes the bytes that are left.
    MOST = 4194304,
    CREATED = TRANSACTION_HEAD_BYTES + TRANSACTION_OUTPUT_BYTES + TRANSACTION_WITNESSED_BYTES,
    SPENT = TRANSACTION_HEAD_BYTES + TRANSACTION_INPUT_BYTES + TRANSACTION_WITNESSED_BYTES +
            TRANSACTION_WITNESS_BYTES,
    FILLED = SPENT + 2 * 4096,
    FILLERS = (MOST - FIRST_AT - CREATED - SPENT) / FILLED,
    LAST = MOST - FIRST_AT - CREATED - SPENT - FILLERS * FILLED,
    MOST_COUNT = FILLERS + 2,
};

static_assert(CREATED == 97 && SPENT == 104 && FILLERS == 505 && LAST == 4391);

// Writes transaction `n` of such a block, of height 9, with `witness`
// bytes of a program and of items, and returns its length. The bytes of
// a program and of items are whatever the memory holds.
static size_t most_write(uint8_t *to, size_t n, size_t witness)
{
    const size_t program = witness < SCRIPT_PROGRAM_MAX ? witness : SCRIPT_PROGRAM_MAX;
    uint8_t id[TRANSACTION_ID_BYTES];
    uint8_t digest[TRANSACTION_DIGEST_BYTES];

    fill_pattern(digest, sizeof digest);
    memset(id, 0, sizeof id);
    store32_le(id, (uint32_t)n);
    if (n == 0) {
        transaction_write_head(to, 9, 0, 1, 0, 0);
        transaction_write_output(to, 0, UINT64_C(500000000), digest);
        return CREATED;
    }
    transaction_write_head(to, 9, 1, 0, (uint32_t)(TRANSACTION_WITNESS_BYTES + witness), 0);
    transaction_write_input(to, 0, id, 7, 0);
    store32_le(transaction_write_witnesses(to), (uint32_t)program);
    store32_le(transaction_write_witnesses(to) + 4, (uint32_t)(witness - program));
    return SPENT + witness;
}

// Writes the header of a block of height 9 over transactions whose
// digests are given, and their number: the roots are theirs, and the
// nonce is the first that proves the work.
static void most_head(uint8_t *bytes, const uint8_t *ids, const uint8_t *wholes, size_t count)
{
    const uint8_t previous[DIGEST] = {0};
    uint8_t nonce[BLOCK_NONCE_BYTES] = {0};
    uint8_t roots[2][DIGEST];
    struct block_tree tree;

    for (size_t which = 0; which < 2; which++) {
        block_tree_begin(&tree);
        for (size_t n = 0; n < count; n++) {
            block_tree_add(&tree, (which == 0 ? ids : wholes) + n * DIGEST);
        }
        block_tree_root(roots[which], &tree);
    }
    do {
        block_write_header(bytes, 9, previous, 1800000000, EASY, roots[0], roots[1], nonce);
        nonce[0]++;
    } while (!block_proved(bytes));
    CHECK(block_write_count(bytes, (uint32_t)count) == bytes + FIRST_AT);
}

// The most bytes that a block has, and a byte more.
static void test_most(void)
{
    struct check_piece piece = check_piece(MOST + 1, false);
    uint8_t *ids = malloc(MOST_COUNT * DIGEST);
    uint8_t *wholes = malloc(MOST_COUNT * DIGEST);
    uint8_t *bytes = piece.at;
    uint8_t *at = bytes + FIRST_AT;
    uint8_t *last = nullptr;
    struct transaction transaction;
    struct block block;

    if (ids == nullptr || wholes == nullptr) {
        CHECK(false);
        return;
    }
    // A block of a byte too many first: the last transaction has a byte
    // more in its witness than fills the block.
    memset(bytes, UNWRITTEN, MOST + 1);
    for (size_t n = 0; n < MOST_COUNT; n++) {
        const size_t len = most_write(at, n, n + 1 < MOST_COUNT ? 2 * 4096 : LAST + 1);

        CHECK(transaction_next(at, len) == len && transaction_read(&transaction, at, len));
        transaction_id(ids + n * DIGEST, &transaction);
        transaction_whole(wholes + n * DIGEST, &transaction);
        last = at;
        at += len;
    }
    CHECK(at == bytes + MOST + 1);
    most_head(bytes, ids, wholes, MOST_COUNT);
    CHECK(!reads_at(&block, bytes, MOST + 1));

    // The same block with that byte taken away, moved up against the
    // memory that may not be touched: it is one, and nothing else of it
    // was in the way.
    CHECK(most_write(last, MOST_COUNT - 1, LAST) == SPENT + LAST);
    memmove(bytes + 1, bytes, MOST);
    bytes++;
    last++;
    CHECK(transaction_read(&transaction, last, SPENT + LAST));
    transaction_whole(wholes + (MOST_COUNT - 1) * DIGEST, &transaction);
    most_head(bytes, ids, wholes, MOST_COUNT);
    CHECK(reads_at(&block, bytes, MOST));
    CHECK(block.count == MOST_COUNT && block.len == MOST && block.first == bytes + FIRST_AT);
    CHECK(block.header.height == 9);

    free(ids);
    free(wholes);
    check_piece_free(&piece);
}

static void run_read(void *argument)
{
    const struct made *m = argument;
    struct block block;

    CHECK(block_read(&block, m->piece.at, m->len));
}

static void run_tree(void *argument)
{
    struct block_tree tree;
    uint8_t digest[DIGEST];

    (void)argument;
    block_tree_begin(&tree);
    for (uint32_t n = 0; n < 100; n++) {
        leaf(digest, n);
        block_tree_add(&tree, digest);
    }
    block_tree_root(digest, &tree);
}

static void run_proved(void *argument)
{
    const struct made *m = argument;

    CHECK(block_proved(m->piece.at));
}

// The stack that the functions take stays below 32 KiB, as that of every
// function of the product does on the processor.
static void test_stack(void)
{
    enum : size_t { MOST_STACK = 32 * 1024 };
    struct made *m = &made[case_named("signed")];

    CHECK(check_stack(run_read, m).len < MOST_STACK);
    CHECK(check_stack(run_read, &made[case_named("drawn, of 16")]).len < MOST_STACK);
    CHECK(check_stack(run_tree, nullptr).len < MOST_STACK);
    CHECK(check_stack(run_proved, m).len < MOST_STACK);
}

// The most bytes of a block that the identifiers of its transactions
// cover, and a byte more. A block of two transactions: one that creates
// coins with `outputs` outputs, and one of `inputs` inputs and no output,
// whose witnesses are programs and items of no bytes. What their
// identifiers cover is 32 bytes of numbers, 73 for an output and 72 for
// an input.
static bool identified_reads(uint32_t outputs, uint32_t inputs)
{
    const size_t created = TRANSACTION_HEAD_BYTES + outputs * TRANSACTION_OUTPUT_BYTES +
                           TRANSACTION_WITNESSED_BYTES;
    const size_t spent = TRANSACTION_HEAD_BYTES + inputs * TRANSACTION_INPUT_BYTES +
                         TRANSACTION_WITNESSED_BYTES + inputs * TRANSACTION_WITNESS_BYTES;
    const size_t len = FIRST_AT + created + spent;
    struct check_piece piece = check_piece(len, false);
    uint8_t *bytes = piece.at;
    uint8_t *first = bytes + FIRST_AT;
    uint8_t *second = first + created;
    uint8_t ids[2 * DIGEST];
    uint8_t wholes[2 * DIGEST];
    uint8_t id[TRANSACTION_ID_BYTES] = {0};
    uint8_t digest[TRANSACTION_DIGEST_BYTES];
    struct transaction transaction;
    struct block block;
    bool reads;

    memset(bytes, 0, len);
    fill_pattern(digest, sizeof digest);
    transaction_write_head(first, 9, 0, outputs, 0, 0);
    for (uint32_t i = 0; i < outputs; i++) {
        transaction_write_output(first, i, 1, digest);
    }
    transaction_write_head(second, 9, inputs, 0, inputs * (uint32_t)TRANSACTION_WITNESS_BYTES, 0);
    for (uint32_t i = 0; i < inputs; i++) {
        // Identifiers that go up with the number of the input.
        store32_be(id, i);
        transaction_write_input(second, i, id, 0, 0);
    }
    CHECK(transaction_read(&transaction, first, created));
    CHECK(transaction_identified_bytes(&transaction) == 16 + 73 * (size_t)outputs);
    transaction_id(ids, &transaction);
    transaction_whole(wholes, &transaction);
    CHECK(transaction_read(&transaction, second, spent));
    CHECK(transaction_identified_bytes(&transaction) == 16 + 72 * (size_t)inputs);
    transaction_id(ids + DIGEST, &transaction);
    transaction_whole(wholes + DIGEST, &transaction);
    most_head(bytes, ids, wholes, 2);
    reads = reads_at(&block, bytes, len);
    check_piece_free(&piece);
    return reads;
}

static void test_identified(void)
{
    // 32 + 73 * 8 + 72 * 14555 is 2^20, and 32 + 73 * 9 + 72 * 14554 is
    // one more. One output more than the first is 73 more.
    CHECK(identified_reads(8, 14555));
    CHECK(!identified_reads(9, 14554));
    CHECK(!identified_reads(9, 14555));
    CHECK(identified_reads(8, 14554));
    CHECK(identified_reads(7, 14555));
}

void test_block(void)
{
    test_headers();
    test_trees();
    make();
    test_cases();
    test_lengths();
    test_changed();
    test_written();
    test_stack();
    unmake();
    test_new_coins();
    test_most();
    test_identified();
}
