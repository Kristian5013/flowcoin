// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "chain/script.h"
#include "crypto/keccak.h"
#include "test/bench.h"

#include <stdlib.h>
#include <string.h>

// What a program costs: the programs that outputs are locked with in
// practice, by the run, and programs that are made to cost the most that
// their length buys, by the byte of program. The second is what a node
// pays for a block of programs: a signature costs it the time that the
// benchmark of SQIsign shows, for 575 bytes of a block.

enum : size_t {
    // As many keys as a transaction may be signed under.
    SIGNERS = 4096,
    WIDE = 575,
};

static uint8_t program[SCRIPT_PROGRAM_MAX];
static size_t program_len;
static uint8_t given[SCRIPT_GIVEN_MAX];
static size_t given_len;
// The keys under which the transaction is signed, in the order of their
// digests, and each with its digest before it while they are put in that
// order.
struct signer {
    uint8_t digest[SCRIPT_DIGEST_BYTES];
    uint8_t key[SCRIPT_KEY_BYTES];
};

static struct signer signers[SIGNERS];
static uint8_t keys[SIGNERS * SCRIPT_KEY_BYTES];
static uint8_t wanted[SIGNERS / 8];
static struct script_asked asked;
static bool spends;

static void run(void)
{
    if (script_run(program, program_len, given, given_len, &asked) != spends) {
        abort();
    }
}

// The digest of the key of a number, which is what a program names the
// key by: the digests go up with the numbers.
static const uint8_t *key(size_t number)
{
    return signers[number].digest;
}

static int by_digest(const void *a, const void *b)
{
    return memcmp(((const struct signer *)a)->digest, ((const struct signer *)b)->digest,
                  SCRIPT_DIGEST_BYTES);
}

static void begin(void)
{
    program_len = 0;
    given_len = 0;
    spends = true;
}

static void operation(uint8_t code)
{
    program[program_len++] = code;
}

// Writes an item into the program, in the fewest bytes.
static void item(const uint8_t *bytes, size_t len)
{
    if (len == 1 && bytes[0] >= 1 && bytes[0] <= 16) {
        program[program_len++] = (uint8_t)(SCRIPT_1 - 1 + bytes[0]);
        return;
    }
    if (len > SCRIPT_DIRECT_MAX) {
        program[program_len++] = SCRIPT_PUSHDATA1;
    }
    program[program_len++] = (uint8_t)len;
    memcpy(program + program_len, bytes, len);
    program_len += len;
}

static void give(const uint8_t *bytes, size_t len)
{
    given[given_len++] = (uint8_t)len;
    memcpy(given + given_len, bytes, len);
    given_len += len;
}

// Fills what is left of the longest program with a piece of `len` bytes
// again and again, up to the room for the byte that ends a program with a
// truth after everything else is taken off the stack.
static void fill(const uint8_t *piece, size_t len, size_t drops)
{
    while (program_len + len + drops + 1 <= SCRIPT_PROGRAM_MAX) {
        memcpy(program + program_len, piece, len);
        program_len += len;
    }
    for (size_t i = 0; i < drops; i++) {
        operation(SCRIPT_DROP);
    }
    operation(SCRIPT_1);
}

void bench_script(void)
{
    static uint8_t bytes[SCRIPT_ITEM_MAX];
    static uint8_t wide[64 * WIDE];
    static const uint8_t truth[1] = {1};
    uint8_t digest[SCRIPT_DIGEST_BYTES];
    uint8_t piece[4 * SCRIPT_DIGEST_BYTES + 16];
    const uint8_t number_two[1] = {2};
    const uint8_t number_three[1] = {3};
    const uint8_t number_32[1] = {32};

    for (size_t i = 0; i < sizeof bytes; i++) {
        bytes[i] = (uint8_t)(167 * i + 13);
    }
    // Keys that are bytes and no keys of SQIsign, which a program does
    // not tell apart.
    for (size_t k = 0; k < SIGNERS; k++) {
        memset(signers[k].key, 0, SCRIPT_KEY_BYTES);
        signers[k].key[0] = (uint8_t)(k >> 8);
        signers[k].key[1] = (uint8_t)k;
        script_key_digest(signers[k].digest, signers[k].key);
    }
    qsort(signers, SIGNERS, sizeof signers[0], by_digest);
    for (size_t k = 0; k < SIGNERS; k++) {
        memcpy(keys + k * SCRIPT_KEY_BYTES, signers[k].key, SCRIPT_KEY_BYTES);
    }
    asked = (struct script_asked){
        .height = 1000,
        .age = 1000,
        .keys = keys,
        .stride = SCRIPT_KEY_BYTES,
        .signers = SIGNERS,
        .wanted = wanted,
    };

    // The program of a key, among as many keys as may sign.
    begin();
    item(key(3000), SCRIPT_DIGEST_BYTES);
    operation(SCRIPT_CHECKSIG);
    bench("script_run, a key", run, 1, 0);

    // Two keys of three.
    begin();
    item(number_two, 1);
    item(key(10), SCRIPT_DIGEST_BYTES);
    item(key(2000), SCRIPT_DIGEST_BYTES);
    item(bytes, SCRIPT_DIGEST_BYTES);
    item(number_three, 1);
    operation(SCRIPT_CHECKMULTISIG);
    bench("script_run, two keys of three", run, 1, 0);

    // A secret of 32 bytes and a key, or another key after a height.
    begin();
    shake256(digest, sizeof digest, bytes, 32);
    operation(SCRIPT_IF);
    operation(SCRIPT_SIZE);
    item(number_32, 1);
    operation(SCRIPT_EQUALVERIFY);
    operation(SCRIPT_SHAKE256);
    item(digest, sizeof digest);
    operation(SCRIPT_EQUALVERIFY);
    item(key(77), SCRIPT_DIGEST_BYTES);
    operation(SCRIPT_CHECKSIG);
    operation(SCRIPT_ELSE);
    item(number_two, 1);
    operation(SCRIPT_CHECKHEIGHTVERIFY);
    operation(SCRIPT_DROP);
    item(key(78), SCRIPT_DIGEST_BYTES);
    operation(SCRIPT_CHECKSIG);
    operation(SCRIPT_ENDIF);
    give(bytes, 32);
    give(truth, 1);
    bench("script_run, a secret and a key", run, 1, 0);

    // The longest program, made of one piece again and again: what a
    // byte of program costs at the most.

    // The longest item copied and taken off.
    begin();
    give(bytes, SCRIPT_ITEM_MAX);
    piece[0] = SCRIPT_DUP;
    piece[1] = SCRIPT_DROP;
    fill(piece, 2, 1);
    bench("a byte of program: copies of the longest item", run, program_len, 0);

    // Three of the longest items copied and taken off.
    begin();
    for (size_t i = 0; i < 3; i++) {
        give(bytes, SCRIPT_ITEM_MAX);
    }
    piece[0] = SCRIPT_3DUP;
    piece[1] = SCRIPT_2DROP;
    piece[2] = SCRIPT_DROP;
    fill(piece, 3, 3);
    bench("a byte of program: three copies at once", run, program_len, 0);

    // The longest item copied twice and the copies compared.
    begin();
    give(bytes, SCRIPT_ITEM_MAX);
    piece[0] = SCRIPT_2DUP;
    piece[1] = SCRIPT_EQUALVERIFY;
    give(bytes, SCRIPT_ITEM_MAX);
    fill(piece, 2, 2);
    bench("a byte of program: copies compared", run, program_len, 0);

    // The longest item from the bottom of a full stack.
    begin();
    for (size_t i = 0; i < SCRIPT_STACK_MAX - 1; i++) {
        give(bytes, SCRIPT_ITEM_MAX);
    }
    piece[0] = 1;
    piece[1] = SCRIPT_STACK_MAX - 2;
    piece[2] = SCRIPT_PICK;
    piece[3] = SCRIPT_DROP;
    fill(piece, 4, SCRIPT_STACK_MAX - 1);
    bench("a byte of program: picks from a full stack", run, program_len, 0);

    // The bottom of a full stack moved to its top.
    begin();
    for (size_t i = 0; i < SCRIPT_STACK_MAX - 1; i++) {
        give(bytes, 1);
    }
    piece[0] = 1;
    piece[1] = SCRIPT_STACK_MAX - 2;
    piece[2] = SCRIPT_ROLL;
    fill(piece, 3, SCRIPT_STACK_MAX - 1);
    bench("a byte of program: rolls of a full stack", run, program_len, 0);

    // Three pairs of the stack turned about.
    begin();
    for (size_t i = 0; i < 6; i++) {
        give(bytes, 1);
    }
    piece[0] = SCRIPT_2ROT;
    fill(piece, 1, 6);
    bench("a byte of program: pairs turned about", run, program_len, 0);

    // An item moved to the second stack and back.
    begin();
    give(bytes, SCRIPT_ITEM_MAX);
    piece[0] = SCRIPT_TOALTSTACK;
    piece[1] = SCRIPT_FROMALTSTACK;
    fill(piece, 2, 1);
    bench("a byte of program: to the second stack and back", run, program_len, 0);

    // As many digests as the length lets a program compute: an item of
    // 62 bytes, its digest, and the digest taken off, in 65 bytes.
    begin();
    piece[0] = 62;
    memcpy(piece + 1, bytes, 62);
    piece[63] = SCRIPT_SHAKE256;
    piece[64] = SCRIPT_DROP;
    fill(piece, 65, 0);
    bench("a byte of program: digests", run, program_len, 0);

    // Keys asked for among as many as may sign, one at a time and three
    // at a time.
    begin();
    piece[0] = SCRIPT_DIGEST_BYTES;
    memcpy(piece + 1, key(1234), SCRIPT_DIGEST_BYTES);
    piece[1 + SCRIPT_DIGEST_BYTES] = SCRIPT_CHECKSIGVERIFY;
    fill(piece, 2 + SCRIPT_DIGEST_BYTES, 0);
    bench("a byte of program: keys asked for", run, program_len, 0);

    begin();
    piece[0] = SCRIPT_1 + 2;
    for (size_t k = 0; k < 3; k++) {
        piece[1 + k * (1 + SCRIPT_DIGEST_BYTES)] = SCRIPT_DIGEST_BYTES;
        memcpy(piece + 2 + k * (1 + SCRIPT_DIGEST_BYTES), key(1000 * (k + 1)),
               SCRIPT_DIGEST_BYTES);
    }
    piece[1 + 3 * (1 + SCRIPT_DIGEST_BYTES)] = SCRIPT_1 + 2;
    piece[2 + 3 * (1 + SCRIPT_DIGEST_BYTES)] = SCRIPT_CHECKMULTISIGVERIFY;
    fill(piece, 3 + 3 * (1 + SCRIPT_DIGEST_BYTES), 0);
    bench("a byte of program: keys asked for, three at a time", run, program_len, 0);

    // Sums of numbers of eight bytes.
    begin();
    give(bytes, 0);
    piece[0] = 8;
    memset(piece + 1, 0x11, 8);
    piece[9] = SCRIPT_ADD;
    piece[10] = SCRIPT_DROP;
    piece[11] = SCRIPT_0;
    fill(piece, 12, 1);
    bench("a byte of program: sums", run, program_len, 0);

    // The longest items put on the stack and taken off.
    begin();
    piece[0] = SCRIPT_PUSHDATA1;
    piece[1] = SCRIPT_ITEM_MAX;
    memcpy(piece + 2, bytes, SCRIPT_ITEM_MAX);
    piece[2 + SCRIPT_ITEM_MAX] = SCRIPT_DROP;
    fill(piece, 3 + SCRIPT_ITEM_MAX, 0);
    bench("a byte of program: the longest items", run, program_len, 0);

    // A part that does not run, of operations and of items without bytes.
    begin();
    operation(SCRIPT_0);
    operation(SCRIPT_IF);
    while (program_len + 2 + 2 <= SCRIPT_PROGRAM_MAX) {
        operation(SCRIPT_DUP);
        operation(SCRIPT_0);
    }
    operation(SCRIPT_ENDIF);
    operation(SCRIPT_1);
    bench("a byte of program: a part that does not run", run, program_len, 0);

    // The keys as far apart as they lie in a transaction.
    for (size_t k = 0; k < 64; k++) {
        memcpy(wide + k * WIDE, signers[k].key, SCRIPT_KEY_BYTES);
    }
    asked.keys = wide;
    asked.stride = WIDE;
    asked.signers = 64;
    begin();
    item(key(40), SCRIPT_DIGEST_BYTES);
    operation(SCRIPT_CHECKSIG);
    bench("script_run, a key of 64 in a transaction", run, 1, 0);
}
