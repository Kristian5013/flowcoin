// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#ifndef TRANSACTION_H
#define TRANSACTION_H

#include "chain/script.h"

#include <stddef.h>
#include <stdint.h>

// A transaction: which bytes are one, what names it, and what makes it
// right to spend the outputs that it names.
//
// A transaction takes outputs of earlier transactions, which are its
// inputs, and makes new ones. An output is an amount, the number of a
// form, and a digest of 64 bytes. There is one form: the digest is that of
// a program (script.h), and whoever spends the output shows the program
// and the items that it starts from, which are the witness of the input.
//
// A program may ask whether the transaction is signed under a key. The
// signatures are not among its items: a transaction has them in a table,
// each with its public key of SQIsign and each over the whole transaction.
// So a key signs a transaction once, however many inputs ask for it.
//
// The bytes of a transaction, every number with its lowest byte first:
//
//   version      4 bytes   TRANSACTION_VERSION
//   height       4         of the lowest block that it may stand in
//   inputs       4         how many there are of each
//   outputs      4
//   an input     72        the identifier of a transaction, the number of
//                          one of its outputs, and the age that the output
//                          has at least, in blocks
//   an output    73        the amount in 8 bytes, the form in one, and
//                          the digest
//
//   witnesses    4         how many bytes the witnesses take together
//   signatures   4         how many there are
//   a witness    8 and up  the length of the program and of the items in
//                          4 bytes each, the program, and the items as
//                          script.h takes them; one for each input
//   a signature  575       a public key and a signature under it
//
// The inputs stand in the order of the outputs that they name: by the
// identifier, as a string of bytes, and under one identifier by the
// number. An output cannot be named twice in a transaction that is written
// so. The signatures stand in the order of the digests of their keys
// (script_key_digest), as strings of bytes, and no key has two.
//
// The identifier of a transaction is the digest of its bytes up to the
// witnesses. A signature covers the identifier, the outputs that the
// transaction spends and the chain that it is made for: so whoever signs
// is not told a wrong amount, and a transaction of one chain is none of
// another. Nothing after the outputs is part of the identifier, so nobody
// changes the identifier of a transaction who cannot sign it, and a key
// may sign before the items of an input are known.
//
// A transaction without inputs creates coins. Its height is that of the
// block it stands in, so no two such transactions are the same bytes, and
// what it may pay is for that block to decide. The height of any other
// transaction keeps it out of the blocks below it, and the age of an
// input keeps the transaction out of a block until the output is that
// many blocks old. This module carries the numbers, and a program may ask
// for them; a block applies them.
//
// Nothing here allocates memory or keeps a copy: a transaction that was
// read is a view of the bytes it was read from, which have to stay as
// they are for as long as it is used.

enum : uint32_t {
    TRANSACTION_VERSION = 1,
};

// The forms of an output.
enum : uint8_t {
    // The digest is that of a program (script_digest), and a witness with
    // which the program spends, spends the output.
    TRANSACTION_FORM_SCRIPT = 1,
};

enum : size_t {
    TRANSACTION_ID_BYTES = 64,
    TRANSACTION_DIGEST_BYTES = 64,
    // The numbers before the inputs, and those before the witnesses.
    TRANSACTION_HEAD_BYTES = 16,
    TRANSACTION_WITNESSED_BYTES = 8,
    TRANSACTION_INPUT_BYTES = TRANSACTION_ID_BYTES + 8,
    TRANSACTION_OUTPUT_BYTES = 9 + TRANSACTION_DIGEST_BYTES,
    // What a witness takes beside its program and its items.
    TRANSACTION_WITNESS_BYTES = 8,
    // A public key, a secret key and a signature of SQIsign in the
    // parameters NIST-V, as the library of its authors has them, and what
    // a signature takes in a transaction, where it follows its key.
    TRANSACTION_KEY_BYTES = SCRIPT_KEY_BYTES,
    TRANSACTION_SECRET_BYTES = 549,
    TRANSACTION_SQISIGN_BYTES = 406,
    TRANSACTION_SIGNATURE_BYTES = TRANSACTION_KEY_BYTES + TRANSACTION_SQISIGN_BYTES,
    // The most signatures of a transaction.
    TRANSACTION_SIGNATURES_MAX = 4096,
};

// A transaction that was read. transaction_read() fills it.
struct transaction {
    const uint8_t *bytes;
    uint32_t height;
    uint32_t inputs;
    uint32_t outputs;
    uint32_t signatures;
    // What its outputs hold together.
    uint64_t paid;
    // Where its first witness lies, and its first signature.
    const uint8_t *witnesses;
    const uint8_t *signed_by;
};

struct transaction_input {
    // The transaction whose output is spent, by its identifier, and which
    // of its outputs.
    const uint8_t *id;
    uint32_t index;
    uint32_t age;
};

struct transaction_output {
    uint64_t amount;
    uint8_t form;
    const uint8_t *digest;
};

struct transaction_witness {
    const uint8_t *program;
    size_t program_len;
    const uint8_t *given;
    size_t given_len;
    // Where the witness of the next input lies.
    const uint8_t *next;
};

// How many bytes a transaction has: of so many inputs and outputs, with
// witnesses of `witnesses` bytes together and so many signatures.
uint64_t transaction_bytes(uint32_t inputs, uint32_t outputs, uint32_t witnesses,
                           uint32_t signatures);

// How many bytes the transaction has that begins at `bytes`, where `len`
// bytes follow one another: what its numbers say, if those are there and
// that many bytes are. Zero otherwise. So the transactions of a block are
// told apart; whether the bytes are a transaction is for transaction_read()
// to say.
size_t transaction_next(const uint8_t *bytes, size_t len);

// Reads a transaction. Returns whether the `len` bytes are one, and fills
// `transaction` only if they are: they are of this version, they are as
// many as their numbers say, the inputs stand in their order, every output
// has an amount above zero and a form that there is, the amounts add up in
// 64 bits, the witnesses are one for each input and take the bytes that
// are said, none with a program or with items longer than script.h lets
// them be, and the signatures are at most TRANSACTION_SIGNATURES_MAX, in
// the order of the digests of their keys, and none where there is no
// input.
//
// What a program does and whether a signature holds is not looked at, nor
// anything outside the bytes: that is for transaction_spends() and
// transaction_verify().
[[nodiscard]] bool transaction_read(struct transaction *transaction, const uint8_t *bytes,
                                    size_t len);

// Whether the transaction creates coins: it has no inputs.
bool transaction_creates(const struct transaction *transaction);

// Input `at`, counted from zero. To ask for one that the transaction does
// not have is a mistake of the caller, which an assertion stops; so it is
// for an output and a signature below.
struct transaction_input transaction_input(const struct transaction *transaction, uint32_t at);

// Output `at` as its TRANSACTION_OUTPUT_BYTES bytes, which is how an
// output is kept until it is spent, and the parts of an output.
const uint8_t *transaction_output(const struct transaction *transaction, uint32_t at);
struct transaction_output transaction_output_parts(
    const uint8_t output[static TRANSACTION_OUTPUT_BYTES]);

// The witness that lies at `at`: transaction->witnesses is the place of
// the first input's, and `next` of each that of the next input's.
struct transaction_witness transaction_witness(const uint8_t *at);

// The public key and the signature of signature `at`.
const uint8_t *transaction_key(const struct transaction *transaction, uint32_t at);
const uint8_t *transaction_signature(const struct transaction *transaction, uint32_t at);

// The identifier of a transaction, and how many bytes of the transaction
// it covers: all of them up to the witnesses, which is what stays of a
// transaction when its programs and signatures are dropped.
void transaction_id(uint8_t id[static TRANSACTION_ID_BYTES],
                    const struct transaction *transaction);
size_t transaction_identified_bytes(const struct transaction *transaction);

// The digest of all the bytes of a transaction, the witnesses and the
// signatures among them, which the identifier leaves out: what a block
// holds of them, so that the bytes of a block are those that its
// identifier stands for.
void transaction_whole(uint8_t digest[static TRANSACTION_DIGEST_BYTES],
                       const struct transaction *transaction);

// Whether the transaction may spend the outputs `spent`, if its signatures
// hold. They are the outputs that its inputs name, in the order of the
// inputs, each as its TRANSACTION_OUTPUT_BYTES bytes: where they come
// from is the caller's to know. It may if every one of them has the
// digest of the program of its input, each program spends with its items,
// every signature is one that a program asked for, and the outputs hold
// together at least what the transaction pays. `*fee` is then what they
// hold beyond that; otherwise it is not written.
//
// A signature that no program asked for makes a transaction wrong, or
// anyone could add one to a transaction of others. A transaction that
// creates coins spends nothing, and may by this pay nothing. spent may be
// null if there are no inputs.
[[nodiscard]] bool transaction_spends(const struct transaction *transaction,
                                      const uint8_t *spent, uint64_t *fee);

// What the signatures of a transaction cover: the digest of `chain`, which
// is the identifier of the first block of the chain that the transaction
// is made for, of the identifier of the transaction, and of the outputs
// that it spends, given as for transaction_spends().
void transaction_signed(uint8_t digest[static TRANSACTION_DIGEST_BYTES],
                        const struct transaction *transaction, const uint8_t *spent,
                        const uint8_t chain[static TRANSACTION_ID_BYTES]);

// Signs what transaction_signed() gave, with a secret key of SQIsign: the
// signature that stands in the transaction beside the public key of it.
// Returns false if the library of SQIsign could not sign, and then the
// signature holds nothing of use. Two signatures of one transaction under
// one key differ: the library draws randomness of the system for each.
// What it does with the secret key, and the stack that it takes, are its
// own (doc/decisions.md).
//
// One signature serves every input of the transaction whose program asks
// for the key. So whoever signs looks at all the outputs that the
// transaction spends, not at one of them.
[[nodiscard]] bool transaction_sign(uint8_t signature[static TRANSACTION_SQISIGN_BYTES],
                                    const uint8_t sk[static TRANSACTION_SECRET_BYTES],
                                    const uint8_t digest[static TRANSACTION_DIGEST_BYTES]);

// Whether signature `at` is one of `digest`, which is what
// transaction_signed() gave, under its key. A transaction is right to
// spend its inputs if transaction_spends() says so and this is true of
// every signature. One is checked independently of another, so they may
// be checked at the same time.
[[nodiscard]] bool transaction_verify(const struct transaction *transaction, uint32_t at,
                                      const uint8_t digest[static TRANSACTION_DIGEST_BYTES]);

// A transaction is written into memory of transaction_bytes() bytes: its
// numbers first, then every input and output into its place, in any
// order, the witnesses one after the other, each where the one before it
// ended, and the keys and the signatures into their places. What was
// written is a transaction if transaction_read() says so. The form of an
// output is TRANSACTION_FORM_SCRIPT. To name a place that the numbers do
// not have is a mistake of the caller, which an assertion stops, and so
// is a program or items longer than script.h lets them be.
//
// A signature covers neither a witness nor a key, so a transaction is
// read and transaction_signed() is asked before its signatures are
// written, and neither minds what stands in their place.
void transaction_write_head(uint8_t *bytes, uint32_t height, uint32_t inputs, uint32_t outputs,
                            uint32_t witnesses, uint32_t signatures);
void transaction_write_input(uint8_t *bytes, uint32_t at,
                             const uint8_t id[static TRANSACTION_ID_BYTES], uint32_t index,
                             uint32_t age);
void transaction_write_output(uint8_t *bytes, uint32_t at, uint64_t amount,
                              const uint8_t digest[static TRANSACTION_DIGEST_BYTES]);

// Where the witness of the first input is written, and the writing of a
// witness, which returns where the next one is written. A witness takes
// TRANSACTION_WITNESS_BYTES bytes and those of its program and its items,
// which may be null where their lengths are zero.
uint8_t *transaction_write_witnesses(uint8_t *bytes);
uint8_t *transaction_write_witness(uint8_t *to, const uint8_t *program, size_t program_len,
                                   const uint8_t *given, size_t given_len);

void transaction_write_key(uint8_t *bytes, uint32_t at,
                           const uint8_t key[static TRANSACTION_KEY_BYTES]);
void transaction_write_signature(uint8_t *bytes, uint32_t at,
                                 const uint8_t signature[static TRANSACTION_SQISIGN_BYTES]);

#endif
