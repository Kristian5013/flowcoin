// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "chain/transaction.h"

#include "base/bytes.h"
#include "crypto/keccak.h"

#include <assert.h>
#include <string.h>

// The library of SQIsign's authors, by its own header.
#include "SQIsign/include/sig.h"

// Where the numbers lie: in a transaction after its version, which is the
// first of them, in an input, in an output, in the numbers before the
// witnesses, and in a witness. And the bytes of the shortest transaction,
// which has its numbers alone.
enum : size_t {
    TRANSACTION_HEIGHT_AT = 4,
    TRANSACTION_INPUTS_AT = 8,
    TRANSACTION_OUTPUTS_AT = 12,
    TRANSACTION_INDEX_AT = TRANSACTION_ID_BYTES,
    TRANSACTION_AGE_AT = TRANSACTION_ID_BYTES + 4,
    TRANSACTION_FORM_AT = 8,
    TRANSACTION_DIGEST_AT = 9,
    TRANSACTION_SIGNATURES_AT = 4,
    TRANSACTION_GIVEN_AT = 4,
    TRANSACTION_LEAST_BYTES = TRANSACTION_HEAD_BYTES + TRANSACTION_WITNESSED_BYTES,
};

// The names of the three digests. Each is computed by cSHAKE256 under its
// name, so the identifier of a transaction is never what a signature
// covers, nor the digest of a program, whatever bytes they are computed
// from. A signature of SQIsign is one of the digest under the second
// name: a key that signs anything else signs other bytes.
static const uint8_t transaction_named[] = "FlowCoin transaction";
static const uint8_t transaction_signed_named[] = "FlowCoin signature";
static const uint8_t transaction_whole_named[] = "FlowCoin witness";

// The numbers of a transaction have 32 bits, and what they count comes to
// less than 2^47 bytes together.
static_assert(TRANSACTION_INPUT_BYTES + TRANSACTION_OUTPUT_BYTES + 1 +
                  TRANSACTION_SIGNATURE_BYTES < (size_t)1 << 15);

// How many bytes a transaction has before its witnesses.
static uint64_t transaction_identified(uint32_t inputs, uint32_t outputs)
{
    return TRANSACTION_HEAD_BYTES + (uint64_t)inputs * TRANSACTION_INPUT_BYTES +
           (uint64_t)outputs * TRANSACTION_OUTPUT_BYTES;
}

uint64_t transaction_bytes(uint32_t inputs, uint32_t outputs, uint32_t witnesses,
                           uint32_t signatures)
{
    return transaction_identified(inputs, outputs) + TRANSACTION_WITNESSED_BYTES + witnesses +
           (uint64_t)signatures * TRANSACTION_SIGNATURE_BYTES;
}

size_t transaction_next(const uint8_t *bytes, size_t len)
{
    if (len < TRANSACTION_LEAST_BYTES) {
        return 0;
    }
    const uint32_t inputs = load32_le(bytes + TRANSACTION_INPUTS_AT);
    const uint32_t outputs = load32_le(bytes + TRANSACTION_OUTPUTS_AT);
    const uint64_t identified = transaction_identified(inputs, outputs);

    if (identified + TRANSACTION_WITNESSED_BYTES > len) {
        return 0;
    }
    const uint8_t *witnessed = bytes + identified;
    const uint64_t total = transaction_bytes(inputs, outputs, load32_le(witnessed),
                                             load32_le(witnessed + TRANSACTION_SIGNATURES_AT));

    return total <= len ? (size_t)total : 0;
}

// Whether the output that one input names comes before the output that
// another names.
static bool transaction_before(const uint8_t *one, const uint8_t *other)
{
    const int order = memcmp(one, other, TRANSACTION_ID_BYTES);

    if (order < 0) {
        return true;
    }
    if (order > 0) {
        return false;
    }
    return load32_le(one + TRANSACTION_INDEX_AT) < load32_le(other + TRANSACTION_INDEX_AT);
}

bool transaction_read(struct transaction *transaction, const uint8_t *bytes, size_t len)
{
    if (len < TRANSACTION_LEAST_BYTES || load32_le(bytes) != TRANSACTION_VERSION) {
        return false;
    }
    const uint32_t inputs = load32_le(bytes + TRANSACTION_INPUTS_AT);
    const uint32_t outputs = load32_le(bytes + TRANSACTION_OUTPUTS_AT);
    const uint64_t identified = transaction_identified(inputs, outputs);

    if (identified + TRANSACTION_WITNESSED_BYTES > len) {
        return false;
    }
    const uint8_t *witnessed = bytes + identified;
    const uint32_t witnesses = load32_le(witnessed);
    const uint32_t signatures = load32_le(witnessed + TRANSACTION_SIGNATURES_AT);

    if (transaction_bytes(inputs, outputs, witnesses, signatures) != len ||
        signatures > TRANSACTION_SIGNATURES_MAX || (inputs == 0 && signatures != 0)) {
        return false;
    }

    const uint8_t *input = bytes + TRANSACTION_HEAD_BYTES;

    for (uint32_t i = 1; i < inputs; i++, input += TRANSACTION_INPUT_BYTES) {
        if (!transaction_before(input, input + TRANSACTION_INPUT_BYTES)) {
            return false;
        }
    }

    const uint8_t *output = witnessed - (size_t)outputs * TRANSACTION_OUTPUT_BYTES;
    uint64_t paid = 0;

    for (uint32_t i = 0; i < outputs; i++, output += TRANSACTION_OUTPUT_BYTES) {
        const uint64_t amount = load64_le(output);

        if (amount == 0 || output[TRANSACTION_FORM_AT] != TRANSACTION_FORM_SCRIPT ||
            amount > UINT64_MAX - paid) {
            return false;
        }
        paid += amount;
    }

    // A witness for each input, and no byte beside them.
    const uint8_t *witness = witnessed + TRANSACTION_WITNESSED_BYTES;
    size_t left = witnesses;

    for (uint32_t i = 0; i < inputs; i++) {
        if (left < TRANSACTION_WITNESS_BYTES) {
            return false;
        }
        const uint32_t program_len = load32_le(witness);
        const uint32_t given_len = load32_le(witness + TRANSACTION_GIVEN_AT);

        if (program_len > SCRIPT_PROGRAM_MAX || given_len > SCRIPT_GIVEN_MAX) {
            return false;
        }
        const size_t taken = TRANSACTION_WITNESS_BYTES + (size_t)program_len + given_len;

        if (taken > left) {
            return false;
        }
        witness += taken;
        left -= taken;
    }
    if (left != 0) {
        return false;
    }

    // The signatures follow the witnesses, each key after one of a
    // lesser digest.
    const uint8_t *signature = witness;
    uint8_t before[SCRIPT_DIGEST_BYTES];

    for (uint32_t i = 0; i < signatures; i++, signature += TRANSACTION_SIGNATURE_BYTES) {
        uint8_t digest[SCRIPT_DIGEST_BYTES];

        script_key_digest(digest, signature);
        if (i != 0 && memcmp(before, digest, sizeof digest) >= 0) {
            return false;
        }
        memcpy(before, digest, sizeof before);
    }

    *transaction = (struct transaction){
        .bytes = bytes,
        .height = load32_le(bytes + TRANSACTION_HEIGHT_AT),
        .inputs = inputs,
        .outputs = outputs,
        .signatures = signatures,
        .paid = paid,
        .witnesses = witnessed + TRANSACTION_WITNESSED_BYTES,
        .signed_by = witness,
    };
    return true;
}

bool transaction_creates(const struct transaction *transaction)
{
    return transaction->inputs == 0;
}

struct transaction_input transaction_input(const struct transaction *transaction, uint32_t at)
{
    assert(at < transaction->inputs);

    const uint8_t *input = transaction->bytes + (size_t)transaction_identified(at, 0);

    return (struct transaction_input){
        .id = input,
        .index = load32_le(input + TRANSACTION_INDEX_AT),
        .age = load32_le(input + TRANSACTION_AGE_AT),
    };
}

const uint8_t *transaction_output(const struct transaction *transaction, uint32_t at)
{
    assert(at < transaction->outputs);
    return transaction->bytes + (size_t)transaction_identified(transaction->inputs, at);
}

struct transaction_output transaction_output_parts(
    const uint8_t output[static TRANSACTION_OUTPUT_BYTES])
{
    return (struct transaction_output){
        .amount = load64_le(output),
        .form = output[TRANSACTION_FORM_AT],
        .digest = output + TRANSACTION_DIGEST_AT,
    };
}

struct transaction_witness transaction_witness(const uint8_t *at)
{
    const size_t program_len = load32_le(at);
    const size_t given_len = load32_le(at + TRANSACTION_GIVEN_AT);
    const uint8_t *program = at + TRANSACTION_WITNESS_BYTES;

    return (struct transaction_witness){
        .program = program,
        .program_len = program_len,
        .given = program + program_len,
        .given_len = given_len,
        .next = program + program_len + given_len,
    };
}

const uint8_t *transaction_key(const struct transaction *transaction, uint32_t at)
{
    assert(at < transaction->signatures);
    return transaction->signed_by + (size_t)at * TRANSACTION_SIGNATURE_BYTES;
}

const uint8_t *transaction_signature(const struct transaction *transaction, uint32_t at)
{
    return transaction_key(transaction, at) + TRANSACTION_KEY_BYTES;
}

// The digest of up to three strings of bytes, one after the other, under
// a name of `name_len` bytes.
static void transaction_digest(uint8_t digest[static TRANSACTION_DIGEST_BYTES],
                               const uint8_t *name, size_t name_len, const uint8_t *one,
                               size_t one_len, const uint8_t *two, size_t two_len,
                               const uint8_t *three, size_t three_len)
{
    struct keccak sponge;

    cshake256_init(&sponge, name, name_len);
    keccak_absorb(&sponge, one, one_len);
    keccak_absorb(&sponge, two, two_len);
    keccak_absorb(&sponge, three, three_len);
    keccak_squeeze(&sponge, digest, TRANSACTION_DIGEST_BYTES);
}

void transaction_id(uint8_t id[static TRANSACTION_ID_BYTES],
                    const struct transaction *transaction)
{
    // The name is a string of C, and the zero that ends it no part of it.
    transaction_digest(id, transaction_named, sizeof transaction_named - 1, transaction->bytes,
                       (size_t)transaction_identified(transaction->inputs, transaction->outputs),
                       nullptr, 0, nullptr, 0);
}

size_t transaction_identified_bytes(const struct transaction *transaction)
{
    return (size_t)transaction_identified(transaction->inputs, transaction->outputs);
}

void transaction_whole(uint8_t digest[static TRANSACTION_DIGEST_BYTES],
                       const struct transaction *transaction)
{
    // The transaction ends with its last signature.
    const uint8_t *end = transaction->signed_by +
                         (size_t)transaction->signatures * TRANSACTION_SIGNATURE_BYTES;

    transaction_digest(digest, transaction_whole_named, sizeof transaction_whole_named - 1,
                       transaction->bytes, (size_t)(end - transaction->bytes), nullptr, 0,
                       nullptr, 0);
}

bool transaction_spends(const struct transaction *transaction, const uint8_t *spent,
                        uint64_t *fee)
{
    uint8_t wanted[TRANSACTION_SIGNATURES_MAX / 8] = {0};
    uint8_t digest[TRANSACTION_DIGEST_BYTES];
    struct script_asked asked = {
        .height = transaction->height,
        .keys = transaction->signed_by,
        .stride = TRANSACTION_SIGNATURE_BYTES,
        .signers = transaction->signatures,
        .wanted = wanted,
    };
    const uint8_t *output = spent;
    const uint8_t *at = transaction->witnesses;
    uint64_t held = 0;

    for (uint32_t i = 0; i < transaction->inputs; i++, output += TRANSACTION_OUTPUT_BYTES) {
        const struct transaction_witness witness = transaction_witness(at);
        const uint64_t amount = load64_le(output);

        if (amount > UINT64_MAX - held) {
            return false;
        }
        held += amount;
        // The program is the one that the output has the digest of.
        script_digest(digest, witness.program, witness.program_len);
        if (output[TRANSACTION_FORM_AT] != TRANSACTION_FORM_SCRIPT ||
            memcmp(output + TRANSACTION_DIGEST_AT, digest, sizeof digest) != 0) {
            return false;
        }
        asked.age = transaction_input(transaction, i).age;
        if (!script_run(witness.program, witness.program_len, witness.given, witness.given_len,
                        &asked)) {
            return false;
        }
        at = witness.next;
    }
    for (uint32_t i = 0; i < transaction->signatures; i++) {
        if ((wanted[i / 8] >> i % 8 & 1) == 0) {
            return false;
        }
    }
    if (held < transaction->paid) {
        return false;
    }
    *fee = held - transaction->paid;
    return true;
}

// The digest of a program is what an output holds.
static_assert((size_t)SCRIPT_DIGEST_BYTES == (size_t)TRANSACTION_DIGEST_BYTES);

void transaction_signed(uint8_t digest[static TRANSACTION_DIGEST_BYTES],
                        const struct transaction *transaction, const uint8_t *spent,
                        const uint8_t chain[static TRANSACTION_ID_BYTES])
{
    uint8_t id[TRANSACTION_ID_BYTES];

    // The identifier stands for the transaction, and it holds the number
    // of the inputs, which is the number of the outputs that follow it.
    transaction_id(id, transaction);
    transaction_digest(digest, transaction_signed_named, sizeof transaction_signed_named - 1,
                       chain, TRANSACTION_ID_BYTES, id, sizeof id, spent,
                       (size_t)transaction->inputs * TRANSACTION_OUTPUT_BYTES);
}

// The functions of the library return zero where they succeed.

bool transaction_sign(uint8_t signature[static TRANSACTION_SQISIGN_BYTES],
                      const uint8_t sk[static TRANSACTION_SECRET_BYTES],
                      const uint8_t digest[static TRANSACTION_DIGEST_BYTES])
{
    unsigned long long len = 0;

    return sqisign_sign_signature(signature, &len, digest, TRANSACTION_DIGEST_BYTES, sk) == 0 &&
           len == TRANSACTION_SQISIGN_BYTES;
}

bool transaction_verify(const struct transaction *transaction, uint32_t at,
                        const uint8_t digest[static TRANSACTION_DIGEST_BYTES])
{
    return sqisign_verify(transaction_signature(transaction, at), TRANSACTION_SQISIGN_BYTES,
                          digest, TRANSACTION_DIGEST_BYTES,
                          transaction_key(transaction, at)) == 0;
}

void transaction_write_head(uint8_t *bytes, uint32_t height, uint32_t inputs, uint32_t outputs,
                            uint32_t witnesses, uint32_t signatures)
{
    uint8_t *witnessed = bytes + (size_t)transaction_identified(inputs, outputs);

    store32_le(bytes, TRANSACTION_VERSION);
    store32_le(bytes + TRANSACTION_HEIGHT_AT, height);
    store32_le(bytes + TRANSACTION_INPUTS_AT, inputs);
    store32_le(bytes + TRANSACTION_OUTPUTS_AT, outputs);
    store32_le(witnessed, witnesses);
    store32_le(witnessed + TRANSACTION_SIGNATURES_AT, signatures);
}

void transaction_write_input(uint8_t *bytes, uint32_t at,
                             const uint8_t id[static TRANSACTION_ID_BYTES], uint32_t index,
                             uint32_t age)
{
    uint8_t *input = bytes + (size_t)transaction_identified(at, 0);

    assert(at < load32_le(bytes + TRANSACTION_INPUTS_AT));
    memcpy(input, id, TRANSACTION_ID_BYTES);
    store32_le(input + TRANSACTION_INDEX_AT, index);
    store32_le(input + TRANSACTION_AGE_AT, age);
}

void transaction_write_output(uint8_t *bytes, uint32_t at, uint64_t amount,
                              const uint8_t digest[static TRANSACTION_DIGEST_BYTES])
{
    uint8_t *output =
        bytes + (size_t)transaction_identified(load32_le(bytes + TRANSACTION_INPUTS_AT), at);

    assert(at < load32_le(bytes + TRANSACTION_OUTPUTS_AT));
    store64_le(output, amount);
    output[TRANSACTION_FORM_AT] = TRANSACTION_FORM_SCRIPT;
    memcpy(output + TRANSACTION_DIGEST_AT, digest, TRANSACTION_DIGEST_BYTES);
}

// Where the numbers before the witnesses lie in a transaction whose first
// numbers are written.
static uint8_t *transaction_witnessed(uint8_t *bytes)
{
    return bytes + (size_t)transaction_identified(load32_le(bytes + TRANSACTION_INPUTS_AT),
                                                  load32_le(bytes + TRANSACTION_OUTPUTS_AT));
}

uint8_t *transaction_write_witnesses(uint8_t *bytes)
{
    return transaction_witnessed(bytes) + TRANSACTION_WITNESSED_BYTES;
}

uint8_t *transaction_write_witness(uint8_t *to, const uint8_t *program, size_t program_len,
                                   const uint8_t *given, size_t given_len)
{
    uint8_t *written = to + TRANSACTION_WITNESS_BYTES;

    assert(program_len <= SCRIPT_PROGRAM_MAX && given_len <= SCRIPT_GIVEN_MAX);
    store32_le(to, (uint32_t)program_len);
    store32_le(to + TRANSACTION_GIVEN_AT, (uint32_t)given_len);
    if (program_len != 0) {
        memcpy(written, program, program_len);
    }
    if (given_len != 0) {
        memcpy(written + program_len, given, given_len);
    }
    return written + program_len + given_len;
}

// Where signature `at` lies in a transaction whose numbers are written.
static uint8_t *transaction_signed_at(uint8_t *bytes, uint32_t at)
{
    uint8_t *witnessed = transaction_witnessed(bytes);

    assert(at < load32_le(witnessed + TRANSACTION_SIGNATURES_AT));
    return witnessed + TRANSACTION_WITNESSED_BYTES + load32_le(witnessed) +
           (size_t)at * TRANSACTION_SIGNATURE_BYTES;
}

void transaction_write_key(uint8_t *bytes, uint32_t at,
                           const uint8_t key[static TRANSACTION_KEY_BYTES])
{
    memcpy(transaction_signed_at(bytes, at), key, TRANSACTION_KEY_BYTES);
}

void transaction_write_signature(uint8_t *bytes, uint32_t at,
                                 const uint8_t signature[static TRANSACTION_SQISIGN_BYTES])
{
    memcpy(transaction_signed_at(bytes, at) + TRANSACTION_KEY_BYTES, signature,
           TRANSACTION_SQISIGN_BYTES);
}
