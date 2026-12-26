// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "chain/transaction.h"

#include "base/bytes.h"
#include "crypto/keccak.h"
#include "test/check.h"
#include "test/suites.h"
#include "test/transaction/vectors.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

enum : size_t {
    KEYS = COUNT(transaction_key_vectors),
    CASES = COUNT(transaction_cases),
    // What a case has at most: the bytes up to its witnesses, the bytes of
    // its witnesses and the inputs.
    BODY_MAX = 2047,
    WITNESSES_MAX = 2047,
    INPUTS_MAX = 16,
    MADE_MAX = BODY_MAX + TRANSACTION_WITNESSED_BYTES + WITNESSES_MAX +
               TRANSACTION_CASE_KEYS * TRANSACTION_SIGNATURE_BYTES,
    // Every output of a call is followed by this many bytes that hold
    // UNWRITTEN before it. One that no longer does was written by mistake.
    GUARD = 16,
};

enum { UNWRITTEN = 0x5c };

static bool unwritten(const uint8_t *bytes, size_t len)
{
    return all_bytes(bytes, len, UNWRITTEN);
}

// The keys of the tests, the digest that an output holds for each, and
// the chain of the cases.
static uint8_t key_pk[KEYS][TRANSACTION_KEY_BYTES];
static uint8_t key_sk[KEYS][TRANSACTION_SECRET_BYTES];
static uint8_t key_digest[KEYS][TRANSACTION_DIGEST_BYTES];
static uint8_t chain[TRANSACTION_ID_BYTES];

// Keys for what the tests write themselves: bytes that are no keys of
// SQIsign, which nothing that reads a transaction tells apart, in the
// ascending order of their digests. The order is found with
// script_key_digest(), which the tests of the script language hold against
// their model.
enum : size_t { MADE_KEYS = 6 };

struct made_key {
    uint8_t digest[SCRIPT_DIGEST_BYTES];
    uint8_t key[TRANSACTION_KEY_BYTES];
};

static struct made_key made_keys[MADE_KEYS];

static int by_digest(const void *a, const void *b)
{
    return memcmp(((const struct made_key *)a)->digest, ((const struct made_key *)b)->digest,
                  SCRIPT_DIGEST_BYTES);
}

// Makes `count` keys and puts them in the order of their digests. Key k
// is the number k with its highest byte first, and nothing after it.
static void order_keys(struct made_key *keys, size_t count)
{
    for (size_t k = 0; k < count; k++) {
        memset(keys[k].key, 0, sizeof keys[k].key);
        store32_be(keys[k].key, (uint32_t)k);
        script_key_digest(keys[k].digest, keys[k].key);
    }
    qsort(keys, count, sizeof keys[0], by_digest);
}

static void test_keys(void)
{
    CHECK(unhex(chain, sizeof chain, transaction_chain) == sizeof chain);
    order_keys(made_keys, MADE_KEYS);
    for (size_t k = 0; k < KEYS; k++) {
        uint8_t expected[TRANSACTION_DIGEST_BYTES];
        uint8_t program[SCRIPT_KEY_PROGRAM];

        // The keys of the library's known answers, a public and a secret
        // one.
        CHECK(unhex(key_pk[k], sizeof key_pk[k], transaction_key_vectors[k].pk) ==
              sizeof key_pk[k]);
        CHECK(unhex(key_sk[k], sizeof key_sk[k], transaction_key_vectors[k].sk) ==
              sizeof key_sk[k]);

        // What an output holds that the key spends.
        script_key_program(program, key_pk[k]);
        script_digest(key_digest[k], program, sizeof program);
        CHECK(unhex(expected, sizeof expected, transaction_key_vectors[k].digest) ==
              sizeof expected);
        CHECK_BYTES(key_digest[k], expected, sizeof expected);
    }
}

// A case as bytes: the transaction, with the keys that sign it in their
// places and nothing yet where their signatures go, and the outputs that
// it spends.
struct made {
    uint8_t bytes[MADE_MAX + GUARD];
    size_t len;
    size_t body_len;
    size_t witnesses_len;
    uint8_t spent[INPUTS_MAX * TRANSACTION_OUTPUT_BYTES];
    struct transaction transaction;
    uint8_t covered[TRANSACTION_DIGEST_BYTES];
};

static struct made made[CASES];

// Where the signatures of a case begin.
static uint8_t *made_signed(struct made *m)
{
    return m->bytes + m->body_len + TRANSACTION_WITNESSED_BYTES + m->witnesses_len;
}

static void make(struct made *m, const struct transaction_case *vector)
{
    uint8_t *witnessed;

    memset(m->bytes, UNWRITTEN, sizeof m->bytes);
    m->body_len = unhex(m->bytes, BODY_MAX, vector->body);
    witnessed = m->bytes + m->body_len;
    m->witnesses_len =
        unhex(witnessed + TRANSACTION_WITNESSED_BYTES, WITNESSES_MAX, vector->witnesses);
    store32_le(witnessed, (uint32_t)m->witnesses_len);
    store32_le(witnessed + 4, (uint32_t)vector->signers);
    m->len = m->body_len + TRANSACTION_WITNESSED_BYTES + m->witnesses_len +
             vector->signers * TRANSACTION_SIGNATURE_BYTES;
    for (size_t k = 0; k < vector->signers; k++) {
        memcpy(made_signed(m) + k * TRANSACTION_SIGNATURE_BYTES, key_pk[vector->keys[k]],
               TRANSACTION_KEY_BYTES);
    }
    unhex(m->spent, sizeof m->spent, vector->spent);
}

// The cases of the model: what a transaction is read as, its identifier,
// whether it may spend, what its signatures cover and the signatures.
static void test_cases(void)
{
    for (size_t c = 0; c < CASES; c++) {
        const struct transaction_case *vector = &transaction_cases[c];
        const unsigned long failures = check_failures;
        struct made *m = &made[c];
        struct transaction *t = &m->transaction;
        const uint8_t *body;
        uint8_t expected[TRANSACTION_DIGEST_BYTES];
        uint8_t id[TRANSACTION_ID_BYTES + GUARD];
        uint8_t whole[TRANSACTION_DIGEST_BYTES + GUARD];
        uint8_t covered[TRANSACTION_DIGEST_BYTES + GUARD];
        uint64_t fee = 0x5c5c;

        make(m, vector);
        body = m->bytes;

        // Its length, by its own numbers.
        CHECK(transaction_next(m->bytes, m->len) == m->len);
        CHECK(transaction_next(m->bytes, m->len + 5) == m->len);
        CHECK(transaction_next(m->bytes, m->len - 1) == 0);
        CHECK(transaction_bytes(load32_le(body + 8), load32_le(body + 12),
                                (uint32_t)m->witnesses_len, (uint32_t)vector->signers) == m->len);

        // The bytes where the signatures go are not looked at.
        CHECK(transaction_read(t, m->bytes, m->len));
        CHECK(t->bytes == m->bytes);
        CHECK(t->height == load32_le(body + 4));
        CHECK(t->inputs == load32_le(body + 8));
        CHECK(t->outputs == load32_le(body + 12));
        CHECK(t->signatures == vector->signers);
        CHECK(t->paid == vector->paid);
        CHECK(t->witnesses == m->bytes + m->body_len + TRANSACTION_WITNESSED_BYTES);
        CHECK(t->signed_by == made_signed(m));
        CHECK(transaction_creates(t) == (t->inputs == 0));
        CHECK(m->body_len == TRANSACTION_HEAD_BYTES + t->inputs * TRANSACTION_INPUT_BYTES +
                                 t->outputs * TRANSACTION_OUTPUT_BYTES);

        // Its parts, where they lie in the bytes.
        const uint8_t *witness = t->witnesses;

        for (uint32_t i = 0; i < t->inputs; i++) {
            const uint8_t *input = body + TRANSACTION_HEAD_BYTES + i * TRANSACTION_INPUT_BYTES;
            const struct transaction_input read = transaction_input(t, i);
            const struct transaction_witness shown = transaction_witness(witness);

            CHECK(read.id == input);
            CHECK(read.index == load32_le(input + 64));
            CHECK(read.age == load32_le(input + 68));
            CHECK(shown.program == witness + 8);
            CHECK(shown.program_len == load32_le(witness));
            CHECK(shown.given == witness + 8 + load32_le(witness));
            CHECK(shown.given_len == load32_le(witness + 4));
            CHECK(shown.next == shown.given + shown.given_len);
            witness = shown.next;
        }
        CHECK(witness == made_signed(m));
        for (uint32_t i = 0; i < t->outputs; i++) {
            const uint8_t *output = body + TRANSACTION_HEAD_BYTES +
                                    t->inputs * TRANSACTION_INPUT_BYTES +
                                    i * TRANSACTION_OUTPUT_BYTES;
            const struct transaction_output parts = transaction_output_parts(output);

            CHECK(transaction_output(t, i) == output);
            CHECK(parts.amount == load64_le(output));
            CHECK(parts.form == TRANSACTION_FORM_SCRIPT && parts.form == output[8]);
            CHECK(parts.digest == output + 9);
        }
        for (uint32_t k = 0; k < t->signatures; k++) {
            CHECK(transaction_key(t, k) == made_signed(m) + k * TRANSACTION_SIGNATURE_BYTES);
            CHECK(transaction_signature(t, k) == transaction_key(t, k) + TRANSACTION_KEY_BYTES);
            CHECK_BYTES(transaction_key(t, k), key_pk[vector->keys[k]], TRANSACTION_KEY_BYTES);
        }

        memset(id, UNWRITTEN, sizeof id);
        transaction_id(id, t);
        CHECK(unwritten(id + TRANSACTION_ID_BYTES, GUARD));
        CHECK(unhex(expected, sizeof expected, vector->id) == sizeof expected);
        CHECK_BYTES(id, expected, sizeof expected);
        // What the identifier covers is the bytes before the witnesses.
        CHECK(transaction_identified_bytes(t) == m->body_len);

        // The digest of all its bytes, while those of its signatures are
        // what the case was made with.
        memset(whole, UNWRITTEN, sizeof whole);
        transaction_whole(whole, t);
        CHECK(unwritten(whole + TRANSACTION_DIGEST_BYTES, GUARD));
        CHECK(unhex(expected, sizeof expected, vector->whole) == sizeof expected);
        CHECK_BYTES(whole, expected, sizeof expected);

        CHECK(transaction_spends(t, m->spent, &fee) == vector->spends);
        CHECK(fee == (vector->spends ? vector->fee : 0x5c5c));

        memset(covered, UNWRITTEN, sizeof covered);
        transaction_signed(covered, t, m->spent, chain);
        CHECK(unwritten(covered + TRANSACTION_DIGEST_BYTES, GUARD));
        CHECK(unhex(expected, sizeof expected, vector->covered) == sizeof expected);
        CHECK_BYTES(covered, expected, sizeof expected);
        memcpy(m->covered, covered, sizeof m->covered);

        // The library of SQIsign signs with randomness of its own, so no
        // signature is a known answer: what is signed here has to verify.
        for (uint32_t k = 0; vector->is_signed && check_sqisign() && k < t->signatures; k++) {
            static uint8_t signature[TRANSACTION_SQISIGN_BYTES + GUARD];

            // Nothing that verifies stands there before the signature.
            CHECK(!transaction_verify(t, k, covered));
            memset(signature, UNWRITTEN, sizeof signature);
            CHECK(transaction_sign(signature, key_sk[vector->keys[k]], covered));
            CHECK(unwritten(signature + TRANSACTION_SQISIGN_BYTES, GUARD));
            memcpy(made_signed(m) + k * TRANSACTION_SIGNATURE_BYTES + TRANSACTION_KEY_BYTES,
                   signature, TRANSACTION_SQISIGN_BYTES);
            CHECK(transaction_verify(t, k, covered));
        }
        // No byte was written after the transaction.
        CHECK(unwritten(m->bytes + m->len, GUARD));
        if (check_failures != failures) {
            printf("  in the case \"%s\"\n", vector->name);
        }
    }
}

// Every case written again by the functions that write, into memory that
// holds other bytes: the same bytes, and none beside them.
static void test_written(void)
{
    static uint8_t bytes[MADE_MAX + GUARD];

    for (size_t c = 0; c < CASES; c++) {
        const struct made *m = &made[c];
        const struct transaction *t = &m->transaction;
        const uint8_t *witness = t->witnesses;
        uint8_t *to;

        memset(bytes, UNWRITTEN, sizeof bytes);
        transaction_write_head(bytes, t->height, t->inputs, t->outputs,
                               (uint32_t)m->witnesses_len, t->signatures);
        // Each kind from its last to its first: the place of one does not
        // come from the one before it.
        for (uint32_t i = t->outputs; i-- > 0;) {
            const struct transaction_output parts =
                transaction_output_parts(transaction_output(t, i));

            transaction_write_output(bytes, i, parts.amount, parts.digest);
        }
        for (uint32_t i = t->inputs; i-- > 0;) {
            const struct transaction_input input = transaction_input(t, i);

            transaction_write_input(bytes, i, input.id, input.index, input.age);
        }
        // What is written comes from memory that holds nothing else, and
        // ends where the process may not read.
        for (uint32_t k = t->signatures; k-- > 0;) {
            struct check_piece key = check_piece(TRANSACTION_KEY_BYTES, false);

            memcpy(key.at, transaction_key(t, k), TRANSACTION_KEY_BYTES);
            transaction_write_signature(bytes, k, transaction_signature(t, k));
            transaction_write_key(bytes, k, key.at);
            check_piece_free(&key);
        }
        to = transaction_write_witnesses(bytes);
        CHECK(to == bytes + m->body_len + TRANSACTION_WITNESSED_BYTES);
        for (uint32_t i = 0; i < t->inputs; i++) {
            const struct transaction_witness shown = transaction_witness(witness);
            struct check_piece program = check_piece(shown.program_len, false);
            struct check_piece items = check_piece(shown.given_len, false);

            if (shown.program_len != 0) {
                memcpy(program.at, shown.program, shown.program_len);
            }
            if (shown.given_len != 0) {
                memcpy(items.at, shown.given, shown.given_len);
            }
            // What has no bytes is null.
            to = transaction_write_witness(to, program.at, shown.program_len, items.at,
                                           shown.given_len);
            check_piece_free(&program);
            check_piece_free(&items);
            witness = shown.next;
        }
        CHECK(to == bytes + m->body_len + TRANSACTION_WITNESSED_BYTES + m->witnesses_len);
        CHECK_BYTES(bytes, m->bytes, m->len);
        CHECK(unwritten(bytes + m->len, GUARD));
    }
}

// A witness without a program and without items is its two numbers, and
// is written from no memory at all.
static void test_written_empty(void)
{
    uint8_t bytes[TRANSACTION_HEAD_BYTES + TRANSACTION_INPUT_BYTES +
                  TRANSACTION_WITNESSED_BYTES + TRANSACTION_WITNESS_BYTES + GUARD];
    const size_t len = sizeof bytes - GUARD;
    const uint8_t id[TRANSACTION_ID_BYTES] = {7};
    struct transaction transaction;
    uint8_t *to;

    memset(bytes, UNWRITTEN, sizeof bytes);
    transaction_write_head(bytes, 0, 1, 0, TRANSACTION_WITNESS_BYTES, 0);
    transaction_write_input(bytes, 0, id, 0, 0);
    to = transaction_write_witness(transaction_write_witnesses(bytes), nullptr, 0, nullptr, 0);
    CHECK(to == bytes + len);
    CHECK(all_bytes(to - TRANSACTION_WITNESS_BYTES, TRANSACTION_WITNESS_BYTES, 0));
    CHECK(unwritten(bytes + len, GUARD));
    CHECK(transaction_read(&transaction, bytes, len));
    CHECK(transaction_bytes(1, 0, TRANSACTION_WITNESS_BYTES, 0) == len);
}

// What the tests write a transaction from themselves, apart from the code
// under test: every number where transaction.h says it lies.
enum : size_t {
    DRAFT_INPUTS = 4,
    DRAFT_OUTPUTS = 4,
    DRAFT_SIGNERS = 4,
    DRAFT_PROGRAM = 80,
    DRAFT_GIVEN = 8,
    DRAFT_MAX = TRANSACTION_HEAD_BYTES + DRAFT_INPUTS * TRANSACTION_INPUT_BYTES +
                DRAFT_OUTPUTS * TRANSACTION_OUTPUT_BYTES + TRANSACTION_WITNESSED_BYTES +
                DRAFT_INPUTS * (TRANSACTION_WITNESS_BYTES + DRAFT_PROGRAM + DRAFT_GIVEN) +
                DRAFT_SIGNERS * TRANSACTION_SIGNATURE_BYTES,
};

struct draft {
    uint32_t version;
    uint32_t height;
    uint32_t inputs;
    uint32_t outputs;
    uint32_t signers;
    struct {
        uint8_t id[TRANSACTION_ID_BYTES];
        uint32_t index;
        uint32_t age;
        uint8_t program[DRAFT_PROGRAM];
        uint32_t program_len;
        uint8_t given[DRAFT_GIVEN];
        uint32_t given_len;
    } input[DRAFT_INPUTS];
    struct {
        uint64_t amount;
        uint8_t form;
        uint8_t digest[TRANSACTION_DIGEST_BYTES];
    } output[DRAFT_OUTPUTS];
    uint8_t key[DRAFT_SIGNERS][TRANSACTION_KEY_BYTES];
};

// Where the numbers before the witnesses of a draft lie, and how long
// its witnesses are.
static size_t draft_witnessed(const struct draft *draft)
{
    return TRANSACTION_HEAD_BYTES + draft->inputs * TRANSACTION_INPUT_BYTES +
           draft->outputs * TRANSACTION_OUTPUT_BYTES;
}

static size_t draft_witnesses(const struct draft *draft)
{
    size_t len = 0;

    for (uint32_t i = 0; i < draft->inputs; i++) {
        len += TRANSACTION_WITNESS_BYTES + draft->input[i].program_len + draft->input[i].given_len;
    }
    return len;
}

// Writes a draft and returns its length.
static size_t draft_write(const struct draft *draft, uint8_t *bytes)
{
    uint8_t *at = bytes;

    store32_le(at, draft->version);
    store32_le(at + 4, draft->height);
    store32_le(at + 8, draft->inputs);
    store32_le(at + 12, draft->outputs);
    at += 16;
    for (uint32_t i = 0; i < draft->inputs; i++, at += 72) {
        memcpy(at, draft->input[i].id, 64);
        store32_le(at + 64, draft->input[i].index);
        store32_le(at + 68, draft->input[i].age);
    }
    for (uint32_t i = 0; i < draft->outputs; i++, at += 73) {
        store64_le(at, draft->output[i].amount);
        at[8] = draft->output[i].form;
        memcpy(at + 9, draft->output[i].digest, 64);
    }
    store32_le(at, (uint32_t)draft_witnesses(draft));
    store32_le(at + 4, draft->signers);
    at += 8;
    for (uint32_t i = 0; i < draft->inputs; i++) {
        store32_le(at, draft->input[i].program_len);
        store32_le(at + 4, draft->input[i].given_len);
        memcpy(at + 8, draft->input[i].program, draft->input[i].program_len);
        memcpy(at + 8 + draft->input[i].program_len, draft->input[i].given,
               draft->input[i].given_len);
        at += 8 + draft->input[i].program_len + draft->input[i].given_len;
    }
    for (uint32_t k = 0; k < draft->signers; k++, at += TRANSACTION_SIGNATURE_BYTES) {
        memcpy(at, draft->key[k], TRANSACTION_KEY_BYTES);
        memset(at + TRANSACTION_KEY_BYTES, 0, TRANSACTION_SQISIGN_BYTES);
    }
    return (size_t)(at - bytes);
}

// The program that spends by itself, which is a truth and nothing that
// is done, and that of a key.
static void draft_anyone(struct draft *draft, uint32_t input)
{
    draft->input[input].program[0] = SCRIPT_1;
    draft->input[input].program[1] = SCRIPT_NOP;
    draft->input[input].program_len = 2;
}

static void draft_key(struct draft *draft, uint32_t input, const uint8_t *key)
{
    script_key_program(draft->input[input].program, key);
    draft->input[input].program_len = SCRIPT_KEY_PROGRAM;
}

// A transaction that is one: three inputs, the first and the last of the
// two keys that sign and the second of nobody's, and two outputs.
static struct draft draft_base(void)
{
    struct draft draft = {.version = 1, .height = 3, .inputs = 3, .outputs = 2, .signers = 2};

    // Two keys with one of a lesser digest before them, one between them
    // and two after them.
    memcpy(draft.key[0], made_keys[1].key, TRANSACTION_KEY_BYTES);
    memcpy(draft.key[1], made_keys[3].key, TRANSACTION_KEY_BYTES);
    for (uint32_t i = 0; i < 3; i++) {
        memset(draft.input[i].id, 0x11 * (int)(i + 1), 64);
    }
    draft.input[0].index = 5;
    draft.input[1].index = 0;
    draft.input[1].age = 7;
    draft.input[2].index = 9;
    draft_key(&draft, 0, draft.key[0]);
    draft_anyone(&draft, 1);
    draft_key(&draft, 2, draft.key[1]);
    draft.output[0].amount = 5;
    draft.output[1].amount = 7;
    for (uint32_t i = 0; i < 2; i++) {
        draft.output[i].form = TRANSACTION_FORM_SCRIPT;
        memset(draft.output[i].digest, 0xd1 + (int)i, 64);
    }
    return draft;
}

static uint8_t drafted[DRAFT_MAX + GUARD];

// Whether the bytes are read as a transaction. One that is not leaves
// what it was to be read into as it was.
static bool reads(const uint8_t *bytes, size_t len)
{
    struct transaction transaction;
    struct transaction before;

    memset(&transaction, UNWRITTEN, sizeof transaction);
    before = transaction;
    if (transaction_read(&transaction, bytes, len)) {
        // A transaction that is read is as long as its numbers say.
        CHECK(transaction_next(bytes, len) == len);
        return true;
    }
    CHECK(memcmp(&transaction, &before, sizeof transaction) == 0);
    return false;
}

static bool draft_reads(const struct draft *draft)
{
    return reads(drafted, draft_write(draft, drafted));
}

// The same of bytes that end where the process may not read: a read past
// their end ends the tests.
static bool reads_fenced(const uint8_t *bytes, size_t len)
{
    struct check_piece piece = check_piece(len, false);
    bool read;

    memcpy(piece.at, bytes, len);
    read = reads(piece.at, len);
    check_piece_free(&piece);
    return read;
}

// The length of a transaction and its numbers.
static void test_lengths(void)
{
    const struct draft base = draft_base();
    const size_t len = draft_write(&base, drafted);
    const size_t witnessed = draft_witnessed(&base);
    struct check_piece piece;
    uint8_t wrapped[24] = {1};

    CHECK(reads(drafted, len));

    // A byte less, and a byte more.
    CHECK(!reads(drafted, len - 1));
    CHECK(!reads(drafted, len + 1));
    CHECK(transaction_next(drafted, len - 1) == 0);

    // Fewer bytes than the numbers take: none, all but one of the first
    // numbers, and those without the ones before the witnesses. The bytes
    // end where the process may not read.
    CHECK(!reads(nullptr, 0));
    CHECK(transaction_next(nullptr, 0) == 0);
    for (size_t cut = 1; cut <= witnessed + TRANSACTION_WITNESSED_BYTES; cut++) {
        if (cut != 15 && cut != 16 && cut != witnessed && cut != witnessed + 7 &&
            cut != witnessed + 8) {
            continue;
        }
        piece = check_piece(cut, false);
        memcpy(piece.at, drafted, cut);
        CHECK(!reads(piece.at, cut));
        CHECK(transaction_next(piece.at, cut) == 0);
        check_piece_free(&piece);
    }

    // Each number one more and one less, in bytes that are as they were.
    for (size_t at = 8; at <= witnessed + 4; at += 4) {
        if (at == 16) {
            at = witnessed;
        }
        for (int change = -1; change <= 1; change += 2) {
            const uint32_t number = load32_le(drafted + at);

            store32_le(drafted + at, number + (uint32_t)change);
            CHECK(!reads(drafted, len));
            store32_le(drafted + at, number);
        }
    }
    CHECK(reads(drafted, len));

    // Numbers whose bytes come to the length of the bytes if they are
    // counted in 32 bits: 2^29 inputs of 72 bytes, and with 72 outputs of
    // 73 bytes that many inputs less 73.
    store32_le(wrapped + 8, UINT32_C(1) << 29);
    CHECK(!reads(wrapped, sizeof wrapped));
    CHECK(transaction_next(wrapped, sizeof wrapped) == 0);
    store32_le(wrapped + 8, (UINT32_C(1) << 29) - 73);
    store32_le(wrapped + 12, 72);
    CHECK(!reads(wrapped, sizeof wrapped));
    CHECK(transaction_next(wrapped, sizeof wrapped) == 0);
    CHECK(transaction_bytes(UINT32_MAX, UINT32_MAX, UINT32_MAX, UINT32_MAX) ==
          UINT64_C(24) + UINT64_C(4294967295) * (72 + 73 + 1 + 575));
    CHECK(transaction_bytes(0, 0, 0, 0) == 24);
    CHECK(transaction_bytes(1, 0, 0, 0) == 96);
    CHECK(transaction_bytes(0, 1, 0, 0) == 97);
    CHECK(transaction_bytes(0, 0, 1, 0) == 25);
    CHECK(transaction_bytes(0, 0, 0, 1) == 24 + 575);
}

static void test_version(void)
{
    struct draft draft = draft_base();

    for (uint32_t bit = 0; bit < 32; bit++) {
        draft.version = UINT32_C(1) ^ UINT32_C(1) << bit;
        CHECK(!draft_reads(&draft));
    }
    draft.version = 2;
    CHECK(!draft_reads(&draft));
    draft.version = 1;
    CHECK(draft_reads(&draft));
}

// Two inputs of nobody's, which name these outputs in this order.
static bool ordered(const uint8_t *first_id, uint32_t first_index, const uint8_t *second_id,
                    uint32_t second_index)
{
    struct draft draft = {.version = 1, .inputs = 2};

    memcpy(draft.input[0].id, first_id, 64);
    memcpy(draft.input[1].id, second_id, 64);
    draft.input[0].index = first_index;
    draft.input[1].index = second_index;
    draft_anyone(&draft, 0);
    draft_anyone(&draft, 1);
    return draft_reads(&draft);
}

// The inputs stand in the order of the outputs that they name.
static void test_order(void)
{
    uint8_t low[64];
    uint8_t high[64];
    struct draft draft = draft_base();

    // By the identifier first, whatever the numbers.
    memset(low, 0x33, 64);
    memset(high, 0x44, 64);
    CHECK(ordered(low, 5, high, 0));
    CHECK(!ordered(high, 0, low, 5));
    CHECK(ordered(low, 0, high, 5));
    CHECK(!ordered(high, 5, low, 0));

    // By its last byte, and by its first, as bytes without a sign.
    memset(high, 0x33, 64);
    high[63] = 0x34;
    CHECK(ordered(low, 9, high, 0));
    CHECK(!ordered(high, 0, low, 9));
    memset(low, 0x7f, 64);
    memset(high, 0x7f, 64);
    high[0] = 0x80;
    CHECK(ordered(low, 9, high, 0));
    CHECK(!ordered(high, 0, low, 9));

    // Under one identifier by the number, as a number: no output twice.
    CHECK(ordered(low, 5, low, 6));
    CHECK(!ordered(low, 6, low, 5));
    CHECK(!ordered(low, 5, low, 5));
    CHECK(!ordered(low, 0, low, 0));
    CHECK(ordered(low, 1, low, 256));
    CHECK(!ordered(low, 256, low, 1));
    CHECK(ordered(low, 2, low, UINT32_C(0x01000000)));
    CHECK(!ordered(low, UINT32_C(0x01000000), low, 2));
    CHECK(ordered(low, UINT32_C(0x7fffffff), low, UINT32_C(0x80000000)));
    CHECK(!ordered(low, UINT32_C(0x80000000), low, UINT32_C(0x7fffffff)));

    // Every input after the one before it: the third as well.
    CHECK(draft_reads(&draft));
    memcpy(draft.input[2].id, draft.input[1].id, 64);
    draft.input[2].index = draft.input[1].index;
    CHECK(!draft_reads(&draft));
    draft.input[2].index = draft.input[1].index + 1;
    CHECK(draft_reads(&draft));
    memcpy(draft.input[2].id, draft.input[0].id, 64);
    draft.input[2].index = draft.input[0].index + 1;
    CHECK(!draft_reads(&draft));
    // One input has no order to keep.
    draft = (struct draft){.version = 1, .inputs = 1};
    draft_anyone(&draft, 0);
    CHECK(draft_reads(&draft));
}

// What an output has to be, and what the outputs add up to.
static void test_outputs(void)
{
    struct draft draft = draft_base();
    struct transaction transaction;
    const struct {
        uint32_t outputs;
        uint64_t amount[3];
        bool adds_up;
    } sums[] = {
        {1, {UINT64_MAX}, true},
        {2, {UINT64_MAX - 1, 1}, true},
        {2, {UINT64_MAX, 1}, false},
        {2, {1, UINT64_MAX}, false},
        {2, {UINT64_C(1) << 63, UINT64_C(1) << 63}, false},
        {3, {UINT64_C(1) << 63, (UINT64_C(1) << 63) - 2, 1}, true},
        {3, {UINT64_C(1) << 63, (UINT64_C(1) << 63) - 1, 1}, false},
        {3, {1, 1, UINT64_MAX - 1}, false},
        {3, {1, 1, UINT64_MAX - 2}, true},
    };

    for (uint32_t i = 0; i < 2; i++) {
        draft = draft_base();
        draft.output[i].amount = 0;
        CHECK(!draft_reads(&draft));
        draft.output[i].amount = 1;
        CHECK(draft_reads(&draft));
        for (int form = 0; form < 256; form++) {
            draft.output[i].form = (uint8_t)form;
            CHECK(draft_reads(&draft) == (form == TRANSACTION_FORM_SCRIPT));
        }
    }
    for (size_t s = 0; s < COUNT(sums); s++) {
        uint64_t paid = 0;

        draft = draft_base();
        draft.outputs = sums[s].outputs;
        for (uint32_t i = 0; i < sums[s].outputs; i++) {
            draft.output[i].amount = sums[s].amount[i];
            draft.output[i].form = TRANSACTION_FORM_SCRIPT;
            paid += sums[s].amount[i];
        }
        CHECK(draft_reads(&draft) == sums[s].adds_up);
        if (sums[s].adds_up) {
            CHECK(transaction_read(&transaction, drafted, draft_write(&draft, drafted)));
            CHECK(transaction.paid == paid);
        }
    }
    // No output at all.
    draft = draft_base();
    draft.outputs = 0;
    CHECK(draft_reads(&draft));
}

// The witnesses: one for each input, in the bytes that are said.
static void test_witnesses(void)
{
    static uint8_t longest[TRANSACTION_HEAD_BYTES + TRANSACTION_INPUT_BYTES +
                           TRANSACTION_WITNESSED_BYTES + TRANSACTION_WITNESS_BYTES +
                           SCRIPT_PROGRAM_MAX + SCRIPT_GIVEN_MAX + 2];
    struct draft draft = draft_base();
    size_t len = draft_write(&draft, drafted);
    const size_t witnessed = draft_witnessed(&draft);
    const uint32_t witnesses = (uint32_t)draft_witnesses(&draft);
    const size_t signed_at = witnessed + TRANSACTION_WITNESSED_BYTES + witnesses;
    uint8_t *witness;

    // A byte after the last witness that is none of a witness: the bytes
    // that follow are moved up for it.
    memmove(drafted + signed_at + 1, drafted + signed_at, len - signed_at);
    store32_le(drafted + witnessed, witnesses + 1);
    CHECK(!reads(drafted, len + 1));
    // The last witness a byte short of what it says.
    draft_write(&draft, drafted);
    memmove(drafted + signed_at - 1, drafted + signed_at, len - signed_at);
    store32_le(drafted + witnessed, witnesses - 1);
    CHECK(!reads(drafted, len - 1));

    // A witness that would begin where fewer bytes are left than its two
    // numbers take: seven, and none.
    draft = draft_base();
    draft.signers = 0;
    draft_anyone(&draft, 0);
    draft_anyone(&draft, 2);
    CHECK(draft_reads(&draft));
    len = draft_write(&draft, drafted);
    CHECK(len == witnessed + TRANSACTION_WITNESSED_BYTES + 3 * (TRANSACTION_WITNESS_BYTES + 2));
    // The second witness is said to hold all that is left but seven
    // bytes, and then all of it. The transaction ends where the process
    // may not read: nothing is read of a witness that is not there.
    witness = drafted + witnessed + TRANSACTION_WITNESSED_BYTES + TRANSACTION_WITNESS_BYTES + 2;
    store32_le(witness, 2 + 2 + 1);
    CHECK(!reads_fenced(drafted, len));
    store32_le(witness, 2 + TRANSACTION_WITNESS_BYTES + 2);
    CHECK(!reads_fenced(drafted, len));
    // And said to hold more than is left, as much as a program may be:
    // nothing is read where the next witness would then lie.
    store32_le(witness, SCRIPT_PROGRAM_MAX);
    CHECK(!reads_fenced(drafted, len));
    store32_le(witness, 2);
    store32_le(witness + 4, SCRIPT_GIVEN_MAX);
    CHECK(!reads_fenced(drafted, len));
    store32_le(witness + 4, 0);
    CHECK(reads_fenced(drafted, len));
    // With a witness that has nothing in the place of the third, it is
    // one again: a witness may be its two numbers alone.
    store32_le(witness, 2 + 2);
    store32_le(witness + TRANSACTION_WITNESS_BYTES + 4, 0);
    store32_le(witness + TRANSACTION_WITNESS_BYTES + 8, 0);
    CHECK(reads(drafted, len));

    // Witnesses where there is no input.
    draft = (struct draft){.version = 1};
    len = draft_write(&draft, drafted);
    CHECK(reads(drafted, len));
    store32_le(drafted + 16, 1);
    drafted[len] = 0;
    CHECK(!reads(drafted, len + 1));
    store32_le(drafted + 16, TRANSACTION_WITNESS_BYTES);
    memset(drafted + len, 0, TRANSACTION_WITNESS_BYTES);
    CHECK(!reads(drafted, len + TRANSACTION_WITNESS_BYTES));

    // A program and items as long as script.h lets them be, and a byte
    // longer each.
    for (int longer = 0; longer < 4; longer++) {
        const uint32_t program_len = SCRIPT_PROGRAM_MAX + (longer == 1);
        const uint32_t given_len = SCRIPT_GIVEN_MAX + (longer == 2);
        const uint32_t taken = (uint32_t)TRANSACTION_WITNESS_BYTES + program_len + given_len;

        memset(longest, 0, sizeof longest);
        store32_le(longest, 1);
        store32_le(longest + 8, 1);
        witness = longest + TRANSACTION_HEAD_BYTES + TRANSACTION_INPUT_BYTES;
        store32_le(witness, taken);
        store32_le(witness + TRANSACTION_WITNESSED_BYTES, longer == 3 ? UINT32_MAX : program_len);
        store32_le(witness + TRANSACTION_WITNESSED_BYTES + 4, given_len);
        CHECK(reads(longest, (size_t)(witness - longest) + TRANSACTION_WITNESSED_BYTES + taken) ==
              (longer == 0));
    }
}

// The signatures: in the order of their keys, none without an input, and
// no more than a transaction may have.
static void test_signatures_read(void)
{
    struct draft draft = draft_base();
    // What transaction.h says the most signatures are, written here once
    // more: a test that took the number from there would follow it.
    const size_t most = 4096;
    size_t len;

    // The same key twice, and the key of the greater digest first.
    memcpy(draft.key[1], draft.key[0], TRANSACTION_KEY_BYTES);
    CHECK(!draft_reads(&draft));
    // Also with a second signature that would come after the first as
    // bytes: the keys decide, and nothing after them.
    len = draft_write(&draft, drafted);
    drafted[len - TRANSACTION_SQISIGN_BYTES] = 1;
    CHECK(!reads(drafted, len));
    draft = draft_base();
    memcpy(draft.key[0], made_keys[3].key, TRANSACTION_KEY_BYTES);
    memcpy(draft.key[1], made_keys[1].key, TRANSACTION_KEY_BYTES);
    CHECK(!draft_reads(&draft));

    // The digests decide and not the keys as bytes: two keys whose bytes
    // stand the other way about than their digests do.
    bool other_way = false;

    for (size_t a = 0; a < MADE_KEYS && !other_way; a++) {
        for (size_t b = a + 1; b < MADE_KEYS && !other_way; b++) {
            if (memcmp(made_keys[a].key, made_keys[b].key, TRANSACTION_KEY_BYTES) > 0) {
                draft = draft_base();
                memcpy(draft.key[0], made_keys[a].key, TRANSACTION_KEY_BYTES);
                memcpy(draft.key[1], made_keys[b].key, TRANSACTION_KEY_BYTES);
                CHECK(draft_reads(&draft));
                memcpy(draft.key[0], made_keys[b].key, TRANSACTION_KEY_BYTES);
                memcpy(draft.key[1], made_keys[a].key, TRANSACTION_KEY_BYTES);
                CHECK(!draft_reads(&draft));
                other_way = true;
            }
        }
    }
    CHECK(other_way);

    // Every key after the one before it: the third as well.
    draft = draft_base();
    draft.signers = 3;
    memcpy(draft.key[2], made_keys[4].key, TRANSACTION_KEY_BYTES);
    CHECK(draft_reads(&draft));
    memcpy(draft.key[2], draft.key[1], TRANSACTION_KEY_BYTES);
    CHECK(!draft_reads(&draft));
    memcpy(draft.key[2], made_keys[2].key, TRANSACTION_KEY_BYTES);
    CHECK(!draft_reads(&draft));
    memcpy(draft.key[2], made_keys[0].key, TRANSACTION_KEY_BYTES);
    CHECK(!draft_reads(&draft));
    // One key has no order to keep.
    draft.signers = 1;
    CHECK(draft_reads(&draft));

    // A signature where there is no input.
    draft = (struct draft){.version = 1, .signers = 1};
    CHECK(!draft_reads(&draft));
    draft.signers = 0;
    CHECK(draft_reads(&draft));

    // As many signatures as a transaction may have, and one more, their
    // keys in the order of their digests.
    draft = (struct draft){.version = 1, .inputs = 1};
    draft_anyone(&draft, 0);
    len = draft_write(&draft, drafted);
    for (size_t more = 0; more < 2; more++) {
        const size_t total = len + (most + more) * TRANSACTION_SIGNATURE_BYTES;
        uint8_t *bytes = calloc(total, 1);
        struct made_key *keys = calloc(most + more, sizeof *keys);

        assert(bytes != nullptr && keys != nullptr);
        order_keys(keys, most + more);
        memcpy(bytes, drafted, len);
        store32_le(bytes + draft_witnessed(&draft) + 4, (uint32_t)(most + more));
        for (size_t k = 0; k < most + more; k++) {
            memcpy(bytes + len + k * TRANSACTION_SIGNATURE_BYTES, keys[k].key,
                   TRANSACTION_KEY_BYTES);
        }
        CHECK(reads(bytes, total) == (more == 0));
        free(keys);
        free(bytes);
    }
}

// What a transaction may spend: the tests of the cases, and here what the
// model has no case for.
struct spending {
    struct draft draft;
    uint8_t spent[DRAFT_INPUTS * TRANSACTION_OUTPUT_BYTES];
};

// The outputs that a draft names, each with an amount and the digest of
// the program that the draft shows for it.
static void spending_lock(struct spending *spending, const uint64_t *amounts)
{
    for (uint32_t i = 0; i < spending->draft.inputs; i++) {
        uint8_t *output = spending->spent + i * TRANSACTION_OUTPUT_BYTES;

        store64_le(output, amounts[i]);
        output[8] = TRANSACTION_FORM_SCRIPT;
        script_digest(output + 9, spending->draft.input[i].program,
                      spending->draft.input[i].program_len);
    }
}

// Whether the draft spends, and with what fee. Where it does not, the fee
// is not written.
static bool spends(const struct spending *spending, uint64_t *fee)
{
    struct transaction transaction;
    uint64_t written = 0x5c5c5c;
    const size_t len = draft_write(&spending->draft, drafted);

    CHECK(transaction_read(&transaction, drafted, len));
    if (transaction_spends(&transaction, spending->draft.inputs == 0 ? nullptr : spending->spent,
                           &written)) {
        *fee = written;
        return true;
    }
    CHECK(written == 0x5c5c5c);
    return false;
}

static void test_spends(void)
{
    const uint64_t amounts[DRAFT_INPUTS] = {6, 4, 2, 0};
    struct spending base = {.draft = draft_base()};
    struct spending spending;
    uint64_t fee = 0;

    // The transaction of the other tests pays 12, and its outputs hold
    // that.
    spending_lock(&base, amounts);
    CHECK(spends(&base, &fee) && fee == 0);

    // An output of another form, and one with another digest: of each
    // input in turn.
    for (uint32_t i = 0; i < 3; i++) {
        uint8_t *output = base.spent + i * TRANSACTION_OUTPUT_BYTES;

        for (int form = 0; form < 256; form += form < 3 ? 1 : 127) {
            output[8] = (uint8_t)form;
            CHECK(spends(&base, &fee) == (form == TRANSACTION_FORM_SCRIPT));
        }
        output[8] = TRANSACTION_FORM_SCRIPT;
        output[9] ^= 1;
        CHECK(!spends(&base, &fee));
        output[9] ^= 1;
        output[72] ^= 0x80;
        CHECK(!spends(&base, &fee));
        output[72] ^= 0x80;
        CHECK(spends(&base, &fee));
    }

    // A program that does not spend, as each input in turn, though the
    // output has its digest.
    for (uint32_t i = 0; i < 3; i++) {
        spending = base;
        spending.draft.signers = 0;
        for (uint32_t other = 0; other < 3; other++) {
            draft_anyone(&spending.draft, other);
        }
        spending_lock(&spending, amounts);
        CHECK(spends(&spending, &fee));
        spending.draft.input[i].program[1] = SCRIPT_NOT;
        spending_lock(&spending, amounts);
        CHECK(!spends(&spending, &fee));
    }

    // What the outputs hold against what is paid: a coin less, and more.
    spending = base;
    store64_le(spending.spent + 2 * TRANSACTION_OUTPUT_BYTES, 1);
    CHECK(!spends(&spending, &fee));
    store64_le(spending.spent + 2 * TRANSACTION_OUTPUT_BYTES, 1002);
    CHECK(spends(&spending, &fee) && fee == 1000);
    store64_le(spending.spent, 0);
    store64_le(spending.spent + TRANSACTION_OUTPUT_BYTES, 0);
    store64_le(spending.spent + 2 * TRANSACTION_OUTPUT_BYTES, 12);
    CHECK(spends(&spending, &fee) && fee == 0);

    // Outputs that hold more together than 64 bits count, and as much as
    // they count.
    store64_le(spending.spent, UINT64_MAX - 1);
    store64_le(spending.spent + TRANSACTION_OUTPUT_BYTES, 1);
    store64_le(spending.spent + 2 * TRANSACTION_OUTPUT_BYTES, 0);
    CHECK(spends(&spending, &fee) && fee == UINT64_MAX - 12);
    store64_le(spending.spent + 2 * TRANSACTION_OUTPUT_BYTES, 1);
    CHECK(!spends(&spending, &fee));
    store64_le(spending.spent, UINT64_MAX);
    store64_le(spending.spent + TRANSACTION_OUTPUT_BYTES, 1);
    store64_le(spending.spent + 2 * TRANSACTION_OUTPUT_BYTES, 0);
    CHECK(!spends(&spending, &fee));
    store64_le(spending.spent, 1);
    store64_le(spending.spent + TRANSACTION_OUTPUT_BYTES, UINT64_MAX);
    CHECK(!spends(&spending, &fee));
    // Outputs whose sum, counted in 64 bits, would be what is paid, and
    // more than that.
    store64_le(spending.spent, UINT64_MAX);
    store64_le(spending.spent + TRANSACTION_OUTPUT_BYTES, 13);
    CHECK(!spends(&spending, &fee));
    store64_le(spending.spent + TRANSACTION_OUTPUT_BYTES, 12);
    store64_le(spending.spent + 2 * TRANSACTION_OUTPUT_BYTES, 1000);
    CHECK(!spends(&spending, &fee));

    // A transaction that creates coins spends nothing: it may pay nothing.
    spending.draft = (struct draft){.version = 1};
    CHECK(spends(&spending, &fee) && fee == 0);
    spending.draft.outputs = 1;
    spending.draft.output[0].amount = 1;
    spending.draft.output[0].form = TRANSACTION_FORM_SCRIPT;
    CHECK(!spends(&spending, &fee));
}

// Every signature is one that a program asked for: with as many keys as
// may sign, each asked for by an input of its own, and then with one of
// them at a time not asked for.
static void test_wanted(void)
{
    // What transaction.h says the most signatures are, written here once
    // more.
    enum : size_t { SIGNERS = 4096 };
    static const size_t unasked[] = {0, 1, 7, 8, 9, 15, 16, 1000, 2047, 2048, 4087, 4088, 4094,
                                     4095};
    static uint8_t spent[SIGNERS * TRANSACTION_OUTPUT_BYTES];
    const size_t body = TRANSACTION_HEAD_BYTES + SIGNERS * TRANSACTION_INPUT_BYTES;
    const size_t witness = TRANSACTION_WITNESS_BYTES + SCRIPT_KEY_PROGRAM;
    const size_t signed_at = body + TRANSACTION_WITNESSED_BYTES + SIGNERS * witness;
    const size_t len = signed_at + SIGNERS * TRANSACTION_SIGNATURE_BYTES;
    uint8_t *bytes = calloc(len, 1);
    struct made_key *keys = calloc(SIGNERS, sizeof *keys);
    uint8_t anyone[SCRIPT_KEY_PROGRAM];
    uint8_t digest_anyone[TRANSACTION_DIGEST_BYTES];
    struct transaction transaction;
    uint64_t fee;

    // A program of the length of a key's that spends by itself: a truth
    // and nothing that is done, and then an item of no bytes put on the
    // stack and taken off again for as long as the program is.
    assert(bytes != nullptr && keys != nullptr);
    order_keys(keys, SIGNERS);
    static_assert(SCRIPT_KEY_PROGRAM % 2 == 0);
    anyone[0] = SCRIPT_1;
    anyone[1] = SCRIPT_NOP;
    for (size_t at = 2; at < SCRIPT_KEY_PROGRAM; at += 2) {
        anyone[at] = SCRIPT_0;
        anyone[at + 1] = SCRIPT_DROP;
    }
    script_digest(digest_anyone, anyone, sizeof anyone);

    store32_le(bytes, 1);
    store32_le(bytes + 8, SIGNERS);
    store32_le(bytes + body, (uint32_t)(SIGNERS * witness));
    store32_le(bytes + body + 4, SIGNERS);
    memset(spent, 0, sizeof spent);
    for (size_t k = 0; k < SIGNERS; k++) {
        uint8_t *key = bytes + signed_at + k * TRANSACTION_SIGNATURE_BYTES;
        uint8_t *shown = bytes + body + TRANSACTION_WITNESSED_BYTES + k * witness;

        // Keys in the order of their digests, and identifiers that go up
        // with their number.
        memcpy(key, keys[k].key, TRANSACTION_KEY_BYTES);
        store32_be(bytes + TRANSACTION_HEAD_BYTES + k * TRANSACTION_INPUT_BYTES, (uint32_t)k);
        store32_le(shown, SCRIPT_KEY_PROGRAM);
        script_key_program(shown + TRANSACTION_WITNESS_BYTES, key);
        spent[k * TRANSACTION_OUTPUT_BYTES] = 1;
        spent[k * TRANSACTION_OUTPUT_BYTES + 8] = TRANSACTION_FORM_SCRIPT;
        script_digest(spent + k * TRANSACTION_OUTPUT_BYTES + 9,
                      shown + TRANSACTION_WITNESS_BYTES, SCRIPT_KEY_PROGRAM);
    }
    CHECK(transaction_read(&transaction, bytes, len));
    CHECK(transaction_spends(&transaction, spent, &fee) && fee == SIGNERS);

    for (size_t u = 0; u < COUNT(unasked); u++) {
        const size_t k = unasked[u];
        uint8_t *program = bytes + body + TRANSACTION_WITNESSED_BYTES + k * witness +
                           TRANSACTION_WITNESS_BYTES;
        uint8_t *digest = spent + k * TRANSACTION_OUTPUT_BYTES + 9;
        uint8_t kept[SCRIPT_KEY_PROGRAM];
        uint8_t kept_digest[TRANSACTION_DIGEST_BYTES];

        // Input k is nobody's: its key is asked for by no program.
        memcpy(kept, program, sizeof kept);
        memcpy(kept_digest, digest, sizeof kept_digest);
        memcpy(program, anyone, sizeof anyone);
        memcpy(digest, digest_anyone, sizeof digest_anyone);
        CHECK(transaction_read(&transaction, bytes, len));
        CHECK(!transaction_spends(&transaction, spent, &fee));
        memcpy(program, kept, sizeof kept);
        memcpy(digest, kept_digest, sizeof kept_digest);
    }
    CHECK(transaction_read(&transaction, bytes, len));
    CHECK(transaction_spends(&transaction, spent, &fee));
    free(keys);
    free(bytes);
}

// The first case that is signed, by its name.
static struct made *made_named(const char *name)
{
    for (size_t c = 0; c < CASES; c++) {
        if (strcmp(transaction_cases[c].name, name) == 0) {
            return &made[c];
        }
    }
    assert(false);
    return nullptr;
}

// What a signature holds for: this transaction, these outputs, this
// chain, and under its own key.
static void test_signatures(void)
{
    static uint8_t signature[TRANSACTION_SQISIGN_BYTES];
    static uint8_t kept[TRANSACTION_SQISIGN_BYTES];
    struct made *m = made_named("two keys");
    struct transaction *t = &m->transaction;
    uint8_t *first = made_signed(m);
    uint8_t *second = first + TRANSACTION_SIGNATURE_BYTES;
    uint8_t digest[TRANSACTION_DIGEST_BYTES];
    const size_t key = transaction_cases[m - made].keys[0];

    if (!check_sqisign()) {
        return;
    }
    CHECK(transaction_verify(t, 0, m->covered) && transaction_verify(t, 1, m->covered));

    // A signature with a bit changed: at its start, in its middle and at
    // its end. And a key with one changed, in its first byte and in its
    // last.
    for (size_t at = 0; at < TRANSACTION_SQISIGN_BYTES;
         at += (TRANSACTION_SQISIGN_BYTES - 1) / 2) {
        first[TRANSACTION_KEY_BYTES + at] ^= 0x10;
        CHECK(!transaction_verify(t, 0, m->covered));
        CHECK(transaction_verify(t, 1, m->covered));
        first[TRANSACTION_KEY_BYTES + at] ^= 0x10;
    }
    first[0] ^= 1;
    CHECK(!transaction_verify(t, 0, m->covered));
    first[0] ^= 1;
    first[TRANSACTION_KEY_BYTES - 1] ^= 0x80;
    CHECK(!transaction_verify(t, 0, m->covered));
    first[TRANSACTION_KEY_BYTES - 1] ^= 0x80;
    CHECK(transaction_verify(t, 0, m->covered));

    // The signature of one key under the other.
    memcpy(kept, first + TRANSACTION_KEY_BYTES, sizeof kept);
    memcpy(first + TRANSACTION_KEY_BYTES, second + TRANSACTION_KEY_BYTES,
           TRANSACTION_SQISIGN_BYTES);
    CHECK(!transaction_verify(t, 0, m->covered));
    memcpy(first + TRANSACTION_KEY_BYTES, kept, sizeof kept);

    // What is covered with a byte changed, at either end.
    memcpy(digest, m->covered, sizeof digest);
    digest[0] ^= 1;
    CHECK(!transaction_verify(t, 0, digest));
    digest[0] ^= 1;
    digest[63] ^= 0x80;
    CHECK(!transaction_verify(t, 1, digest));

    // A signature of other bytes under the same key is one of those bytes
    // and none of the transaction.
    CHECK(transaction_sign(signature, key_sk[key], digest));
    memcpy(first + TRANSACTION_KEY_BYTES, signature, sizeof signature);
    CHECK(transaction_verify(t, 0, digest));
    CHECK(!transaction_verify(t, 0, m->covered));

    // A second signature of the transaction is another one, since the
    // library draws randomness for each, and holds as the first does.
    CHECK(transaction_sign(signature, key_sk[key], m->covered));
    CHECK(memcmp(signature, kept, sizeof kept) != 0);
    memcpy(first + TRANSACTION_KEY_BYTES, signature, sizeof signature);
    CHECK(transaction_verify(t, 0, m->covered));
    memcpy(first + TRANSACTION_KEY_BYTES, kept, sizeof kept);
    CHECK(transaction_verify(t, 0, m->covered));
}

// What the identifier is made of, and what a signature covers.
static void test_covered(void)
{
    struct made *m = made_named("two keys");
    struct transaction *t = &m->transaction;
    const size_t spent_len = t->inputs * TRANSACTION_OUTPUT_BYTES;
    uint8_t id[TRANSACTION_ID_BYTES];
    uint8_t changed[TRANSACTION_ID_BYTES];
    uint8_t whole[TRANSACTION_DIGEST_BYTES];
    uint8_t covered[TRANSACTION_DIGEST_BYTES];
    uint8_t other[TRANSACTION_ID_BYTES];

    transaction_id(id, t);
    transaction_whole(whole, t);
    // Every byte up to the witnesses is part of the identifier, of what a
    // signature covers and of the digest of the whole.
    for (size_t at = 0; at < m->body_len; at++) {
        m->bytes[at] ^= 0x04;
        transaction_id(changed, t);
        CHECK(memcmp(changed, id, sizeof id) != 0);
        transaction_signed(covered, t, m->spent, chain);
        CHECK(memcmp(covered, m->covered, sizeof covered) != 0);
        transaction_whole(changed, t);
        CHECK(memcmp(changed, whole, sizeof whole) != 0);
        m->bytes[at] ^= 0x04;
    }
    // No byte after them is part of the first two, and every one of the
    // digest of the whole: so the last byte, and not the byte after that.
    // The first two hundred are tried, then one in a thousand, then those
    // two.
    size_t tried = 0;

    for (size_t at = m->body_len; at <= m->len; tried++) {
        m->bytes[at] ^= 0x04;
        transaction_id(changed, t);
        CHECK_BYTES(changed, id, sizeof id);
        transaction_signed(covered, t, m->spent, chain);
        CHECK_BYTES(covered, m->covered, sizeof covered);
        transaction_whole(changed, t);
        CHECK((memcmp(changed, whole, sizeof whole) != 0) == (at < m->len));
        m->bytes[at] ^= 0x04;
        at = at < m->body_len + 200 || at >= m->len - 1 ? at + 1
             : at + 997 < m->len - 1 ? at + 997 : m->len - 1;
    }
    CHECK(tried == 200 + (m->len - 1 - m->body_len - 200 + 996) / 997 + 2);
    // The digest of the whole is neither of the other two.
    CHECK(memcmp(whole, id, sizeof id) != 0 && memcmp(whole, m->covered, sizeof whole) != 0);
    // Every byte of the outputs that are spent is covered, and every byte
    // of the chain.
    for (size_t at = 0; at < spent_len; at++) {
        m->spent[at] ^= 0x04;
        transaction_signed(covered, t, m->spent, chain);
        CHECK(memcmp(covered, m->covered, sizeof covered) != 0);
        m->spent[at] ^= 0x04;
    }
    memcpy(other, chain, sizeof other);
    for (size_t at = 0; at < sizeof other; at++) {
        other[at] ^= 0x04;
        transaction_signed(covered, t, m->spent, other);
        CHECK(memcmp(covered, m->covered, sizeof covered) != 0);
        other[at] ^= 0x04;
    }
    transaction_signed(covered, t, m->spent, chain);
    CHECK_BYTES(covered, m->covered, sizeof covered);
    // What is covered is not the identifier, though one hash computes
    // both.
    CHECK(memcmp(covered, id, sizeof id) != 0);
}

// A part that a transaction does not have, asked for or written.
enum misuse {
    MISUSE_INPUT,
    MISUSE_OUTPUT,
    MISUSE_KEY,
    MISUSE_SIGNATURE,
    MISUSE_WRITE_INPUT,
    MISUSE_WRITE_OUTPUT,
    MISUSE_WRITE_KEY,
    MISUSE_WRITE_SIGNATURE,
    MISUSE_WRITE_PROGRAM,
    MISUSE_WRITE_GIVEN,
    MISUSES,
};

struct misuse_call {
    enum misuse misuse;
    // How far past the last part that there is: zero is the last one.
    uint32_t past;
};

static void run_misuse(void *argument)
{
    static uint8_t bytes[DRAFT_MAX];
    static uint8_t signature[TRANSACTION_SQISIGN_BYTES];
    static uint8_t long_witness[TRANSACTION_WITNESS_BYTES + SCRIPT_PROGRAM_MAX +
                                SCRIPT_GIVEN_MAX + 4];
    static uint8_t source[SCRIPT_GIVEN_MAX + 2];
    const struct misuse_call *call = argument;
    const struct draft draft = draft_base();
    const uint8_t id[TRANSACTION_ID_BYTES] = {0};
    struct transaction transaction;

    if (!transaction_read(&transaction, bytes, draft_write(&draft, bytes))) {
        return;
    }
    switch (call->misuse) {
    case MISUSE_INPUT:
        transaction_input(&transaction, draft.inputs - 1 + call->past);
        break;
    case MISUSE_OUTPUT:
        transaction_output(&transaction, draft.outputs - 1 + call->past);
        break;
    case MISUSE_KEY:
        transaction_key(&transaction, draft.signers - 1 + call->past);
        break;
    case MISUSE_SIGNATURE:
        transaction_signature(&transaction, draft.signers - 1 + call->past);
        break;
    case MISUSE_WRITE_INPUT:
        transaction_write_input(bytes, draft.inputs - 1 + call->past, id, 0, 0);
        break;
    case MISUSE_WRITE_OUTPUT:
        transaction_write_output(bytes, draft.outputs - 1 + call->past, 1, id);
        break;
    case MISUSE_WRITE_KEY:
        transaction_write_key(bytes, draft.signers - 1 + call->past, draft.key[0]);
        break;
    case MISUSE_WRITE_SIGNATURE:
        transaction_write_signature(bytes, draft.signers - 1 + call->past, signature);
        break;
    // The longest program with the longest items, and one of the two a
    // byte or two longer.
    case MISUSE_WRITE_PROGRAM:
        transaction_write_witness(long_witness, source, SCRIPT_PROGRAM_MAX + call->past, source,
                                  SCRIPT_GIVEN_MAX);
        break;
    default:
        transaction_write_witness(long_witness, source, SCRIPT_PROGRAM_MAX, source,
                                  SCRIPT_GIVEN_MAX + call->past);
        break;
    }
}

static void test_misuse(void)
{
    for (int misuse = 0; misuse < MISUSES; misuse++) {
        struct misuse_call call = {.misuse = (enum misuse)misuse};

        CHECK(!check_aborts(run_misuse, &call));
        call.past = 1;
        CHECK(check_aborts(run_misuse, &call));
        call.past = 2;
        CHECK(check_aborts(run_misuse, &call));
    }
}

static void run_spends(void *argument)
{
    struct made *m = argument;
    uint64_t fee;

    CHECK(transaction_spends(&m->transaction, m->spent, &fee));
}

static void run_read(void *argument)
{
    struct made *m = argument;
    struct transaction transaction;

    CHECK(transaction_read(&transaction, m->bytes, m->len));
}

static void run_covered(void *argument)
{
    struct made *m = argument;
    uint8_t covered[TRANSACTION_DIGEST_BYTES];

    transaction_signed(covered, &m->transaction, m->spent, chain);
    CHECK_BYTES(covered, m->covered, sizeof covered);
}

static void run_whole(void *argument)
{
    struct made *m = argument;
    uint8_t whole[TRANSACTION_DIGEST_BYTES];
    uint8_t id[TRANSACTION_ID_BYTES];

    transaction_whole(whole, &m->transaction);
    transaction_id(id, &m->transaction);
    CHECK(memcmp(whole, id, sizeof whole) != 0);
}

// The stack that the functions take stays below 32 KiB, as that of every
// function of the product does on the processor.
static void test_stack(void)
{
    enum : size_t { MOST = 32 * 1024 };
    struct made *m = made_named("wide");

    CHECK(check_stack(run_read, m).len < MOST);
    CHECK(check_stack(run_spends, m).len < MOST);
    CHECK(check_stack(run_covered, m).len < MOST);
    CHECK(check_stack(run_whole, m).len < MOST);
}

void test_transaction(void)
{
    test_keys();
    test_cases();
    test_written();
    test_written_empty();
    test_lengths();
    test_version();
    test_order();
    test_outputs();
    test_witnesses();
    test_signatures_read();
    test_spends();
    test_wanted();
    test_signatures();
    test_covered();
    test_misuse();
    test_stack();
}
