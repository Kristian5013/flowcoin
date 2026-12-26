// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#ifndef SCRIPT_H
#define SCRIPT_H

#include <stddef.h>
#include <stdint.h>

// The language in which an output says who may spend it.
//
// An output holds the digest of a program. Whoever spends it shows the
// program and the items that it starts from, and the output is spent if
// the program then runs to its end and leaves one item, which is true.
//
// A program is a string of bytes that works on a stack of items, each a
// string of up to SCRIPT_ITEM_MAX bytes. It runs from its first byte to
// its last and never goes back, so it ends, and what it costs is known
// from its length.
//
// The operations are those of Bitcoin's Script, under the numbers and the
// names that they have there, so that a program which is written for the
// one is written for the other operation by operation. What differs:
//
//   - A program does not take signatures from the stack. It asks whether
//     the transaction is signed under a key, and the signatures are the
//     transaction's to hold. So SCRIPT_CHECKMULTISIG takes the number of
//     signatures that it wants and the keys, and nothing else.
//   - A program names a key by the digest of it (script_key_digest). A
//     public key of SQIsign is longer than an item may be, and it stands
//     in the transaction beside its signature.
//   - There is one hash, SHAKE256, which is the hash of the ledger. Those
//     of Bitcoin are not there: for each of them a quantum computer finds
//     two inputs with one digest in fewer than 2^128 steps.
//   - A lock is by the height of the transaction or by the age of the
//     input, in blocks. There is none by the clock.
//   - SCRIPT_CAT, which Bitcoin has switched off, joins two items.
//   - There is no operation that divides a program into the parts that a
//     signature covers: a signature covers the transaction.
//   - A number has up to eight bytes, not four.
//
// A thing is written in one way. An item is put into a program in the
// fewest bytes that put it there: the item of no bytes by SCRIPT_0, an
// item of one byte that is a number from 1 to 16 or the number -1 by the
// operation that is that number, any other item of up to 75 bytes by a
// byte that is its length, and a longer one by SCRIPT_PUSHDATA1 and a
// byte that is its length. False is the item of no bytes and true the
// item of the one byte 1. A number is a whole number above -2^63 and
// below 2^63, written with its lowest byte first in as few bytes as hold
// it and its sign, which is the highest bit of the last byte; zero is the
// item of no bytes. An operation that takes a truth or a number refuses
// any other item, a program with a byte that has no meaning is refused
// also where that byte would not have run, and a program that is refused
// does not spend.
//
// Below, the items that an operation takes are named from the lowest to
// the top one, and it puts its result in their place.
enum : uint8_t {
    // The item of no bytes.
    SCRIPT_0 = 0x00,
    // The bytes from 0x01 to SCRIPT_DIRECT_MAX: an item of that many
    // bytes, which follow. And an item whose length is the byte that
    // follows, from SCRIPT_DIRECT_MAX + 1 to SCRIPT_ITEM_MAX.
    SCRIPT_PUSHDATA1 = 0x4c,
    // The numbers -1 and 1 to 16.
    SCRIPT_1NEGATE = 0x4f,
    SCRIPT_1 = 0x51,
    SCRIPT_16 = 0x60,

    // Nothing.
    SCRIPT_NOP = 0x61,
    // Takes a truth. What follows runs if it is true, for SCRIPT_NOTIF if
    // it is false, up to the SCRIPT_ELSE of this one, and otherwise from
    // there on; the SCRIPT_ENDIF of the two ends both. One may stand
    // inside another, SCRIPT_NESTED_MAX deep, and has one SCRIPT_ELSE at
    // most.
    SCRIPT_IF = 0x63,
    SCRIPT_NOTIF = 0x64,
    SCRIPT_ELSE = 0x67,
    SCRIPT_ENDIF = 0x68,
    // Takes a truth, and the program is refused if it is false.
    SCRIPT_VERIFY = 0x69,
    // The program is refused.
    SCRIPT_RETURN = 0x6a,

    // Moves the top item to a second stack, and the top item of that one
    // back. The two stacks hold SCRIPT_STACK_MAX items together.
    SCRIPT_TOALTSTACK = 0x6b,
    SCRIPT_FROMALTSTACK = 0x6c,
    // a b -> nothing.
    SCRIPT_2DROP = 0x6d,
    // a b -> a b a b.
    SCRIPT_2DUP = 0x6e,
    // a b c -> a b c a b c.
    SCRIPT_3DUP = 0x6f,
    // a b c d -> a b c d a b.
    SCRIPT_2OVER = 0x70,
    // a b c d e f -> c d e f a b.
    SCRIPT_2ROT = 0x71,
    // a b c d -> c d a b.
    SCRIPT_2SWAP = 0x72,
    // A truth, and once more if it is true.
    SCRIPT_IFDUP = 0x73,
    // Puts the number of items on the stack there.
    SCRIPT_DEPTH = 0x74,
    // a -> nothing.
    SCRIPT_DROP = 0x75,
    // a -> a a.
    SCRIPT_DUP = 0x76,
    // a b -> b.
    SCRIPT_NIP = 0x77,
    // a b -> a b a.
    SCRIPT_OVER = 0x78,
    // Takes a number that is not below zero, and puts a copy of the item
    // that then lies that many items under the top one on the stack.
    SCRIPT_PICK = 0x79,
    // Takes such a number, and moves the item that then lies that many
    // items under the top one to the top.
    SCRIPT_ROLL = 0x7a,
    // a b c -> b c a.
    SCRIPT_ROT = 0x7b,
    // a b -> b a.
    SCRIPT_SWAP = 0x7c,
    // a b -> b a b.
    SCRIPT_TUCK = 0x7d,

    // a b -> a followed by b, which together are no longer than an item.
    SCRIPT_CAT = 0x7e,
    // Puts the length of the top item on the stack, which stays.
    SCRIPT_SIZE = 0x82,

    // Whether a and b are the same bytes, and that they are: the program
    // is refused if not, and nothing is put on the stack.
    SCRIPT_EQUAL = 0x87,
    SCRIPT_EQUALVERIFY = 0x88,

    // Of a number: one more, one less, the same with the other sign, and
    // without a sign.
    SCRIPT_1ADD = 0x8b,
    SCRIPT_1SUB = 0x8c,
    SCRIPT_NEGATE = 0x8f,
    SCRIPT_ABS = 0x90,
    // Whether a number is zero, and whether it is not.
    SCRIPT_NOT = 0x91,
    SCRIPT_0NOTEQUAL = 0x92,
    // Of two numbers: the sum, and a less b. A result that is no number
    // is refused, here and above.
    SCRIPT_ADD = 0x93,
    SCRIPT_SUB = 0x94,
    // Whether neither of two numbers is zero, and whether not both are.
    SCRIPT_BOOLAND = 0x9a,
    SCRIPT_BOOLOR = 0x9b,
    // Whether two numbers are the same, that they are, whether they are
    // not, and whether a is less than b, greater, not greater, not less.
    SCRIPT_NUMEQUAL = 0x9c,
    SCRIPT_NUMEQUALVERIFY = 0x9d,
    SCRIPT_NUMNOTEQUAL = 0x9e,
    SCRIPT_LESSTHAN = 0x9f,
    SCRIPT_GREATERTHAN = 0xa0,
    SCRIPT_LESSTHANOREQUAL = 0xa1,
    SCRIPT_GREATERTHANOREQUAL = 0xa2,
    // The lesser and the greater of two numbers.
    SCRIPT_MIN = 0xa3,
    SCRIPT_MAX = 0xa4,
    // a b c -> whether the number a is not below b and below c.
    SCRIPT_WITHIN = 0xa5,

    // SHAKE256 of the top item, SCRIPT_DIGEST_BYTES of it. A program
    // computes at most one for every SCRIPT_DIGEST_EVERY bytes of itself
    // and of what it is given, a part of that many counting as a whole.
    // Bitcoin has no operation of this number.
    SCRIPT_SHAKE256 = 0xc0,

    // Takes the digest of a public key, which is SCRIPT_DIGEST_BYTES
    // bytes: whether the transaction is signed under the key, and that it
    // is.
    SCRIPT_CHECKSIG = 0xac,
    SCRIPT_CHECKSIGVERIFY = 0xad,
    // m, the digests of n keys, n -> whether the transaction is signed
    // under m of the keys and no more, and that it is. m is from 0 to n.
    SCRIPT_CHECKMULTISIG = 0xae,
    SCRIPT_CHECKMULTISIGVERIFY = 0xaf,

    // The top item is a number that is not below zero, and stays. The
    // program is refused unless the height of the transaction is at least
    // that, and unless the age of the input is. A block applies the two:
    // it holds no transaction of a height above its own, and spends no
    // output that is not as many blocks old as the input says. In Bitcoin
    // these are CHECKLOCKTIMEVERIFY and CHECKSEQUENCEVERIFY.
    SCRIPT_CHECKHEIGHTVERIFY = 0xb1,
    SCRIPT_CHECKAGEVERIFY = 0xb2,
};

enum : size_t {
    SCRIPT_PROGRAM_MAX = 4096,
    SCRIPT_ITEM_MAX = 128,
    SCRIPT_DIRECT_MAX = 75,
    SCRIPT_STACK_MAX = 64,
    SCRIPT_NESTED_MAX = 16,
    SCRIPT_NUMBER_MAX = 8,
    // A public key of SQIsign in the parameters NIST-V.
    SCRIPT_KEY_BYTES = 169,
    SCRIPT_DIGEST_BYTES = 64,
    SCRIPT_DIGEST_EVERY = 64,
    // What the items of a program take at most, each with the byte that
    // gives its length.
    SCRIPT_GIVEN_MAX = SCRIPT_STACK_MAX * (SCRIPT_ITEM_MAX + 1),
};

// What a program may ask about the transaction that it is run for.
struct script_asked {
    // The height of the transaction and the age of the input.
    uint32_t height;
    uint32_t age;
    // The public keys that the transaction is signed under: `signers` of
    // them, of SCRIPT_KEY_BYTES bytes each, the first at `keys` and each
    // `stride` bytes after the one before, in ascending order of their
    // digests as strings of bytes. Whether the signatures hold is not for
    // a program to know: who runs it sees to that.
    const uint8_t *keys;
    size_t stride;
    size_t signers;
    // A bit for each key, the lowest bit of the first byte for the first:
    // set when a program asks for the key. So the caller learns of a
    // signature that no program wanted. Null if there are no signers.
    uint8_t *wanted;
};

// Runs a program. `given` holds the items that it starts from, from the
// lowest to the top one, each as a byte with its length and then its
// bytes. Returns whether the program spends: it is at most
// SCRIPT_PROGRAM_MAX bytes, the items are well formed and fill `given`,
// no operation is refused, the two stacks never hold more than
// SCRIPT_STACK_MAX items, and in the end the stack holds one, which is
// true.
//
// program and given may be null where their lengths are zero.
[[nodiscard]] bool script_run(const uint8_t *program, size_t program_len, const uint8_t *given,
                              size_t given_len, const struct script_asked *asked);

// The digest of a program, which is what an output holds of it.
void script_digest(uint8_t digest[static SCRIPT_DIGEST_BYTES], const uint8_t *program,
                   size_t program_len);

// The digest of a public key, which is what a program names the key by.
void script_key_digest(uint8_t digest[static SCRIPT_DIGEST_BYTES],
                       const uint8_t key[static SCRIPT_KEY_BYTES]);

// The program of an output that one key spends: the digest of the key,
// and SCRIPT_CHECKSIG. It is SCRIPT_KEY_PROGRAM bytes.
enum : size_t { SCRIPT_KEY_PROGRAM = SCRIPT_DIGEST_BYTES + 2 };
void script_key_program(uint8_t program[static SCRIPT_KEY_PROGRAM],
                        const uint8_t key[static SCRIPT_KEY_BYTES]);

#endif
