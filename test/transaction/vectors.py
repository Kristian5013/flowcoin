#!/usr/bin/env python3
# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit.

"""Writes vectors.h, the known answers of the tests of transactions.

The answers are from a model that shares nothing with the code under test.
It writes a transaction byte by byte as transaction.h describes one, and
takes what it does not define itself from the models of the modules below:
cSHAKE256 from the transcription of SP 800-185 in the generator of Keccak's
answers, which is checked here against the samples of NIST once more, and
what a program does from the model of the script language.

The keys are the first of the known answers of the library of SQIsign,
which has a public and a secret key in every record. No signature is
among the answers: the library draws randomness for each, so no two are
the same, and the tests sign for themselves. The digest of a whole
transaction is that of a transaction in which nothing is signed yet: every
byte of a signature is 0x5c there, which is what the tests fill the place
with.

Usage: vectors.py > vectors.h
"""

import os
import sys
from hashlib import shake_256

# The models of the modules that a transaction stands on. Importing them is
# not to leave their compiled form in the tree.
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from keccak import vectors as keccak  # noqa: E402
from script import vectors as script  # noqa: E402

VERSION = 1
FORM_SCRIPT = 1
KEY_BYTES = 169
SECRET_BYTES = 549
SIGNATURE_BYTES = 406
# The known answers of the library, for the parameters NIST-V.
KNOWN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "SQIsign", "KAT",
                     "PQCsignKAT_549_SQIsign_p664_17.rsp")
# What stands in the place of a signature that is not made.
UNSIGNED = bytes([0x5c]) * SIGNATURE_BYTES


def digest(name, data):
    """A digest of the ledger: cSHAKE256 under a name, 64 bytes."""
    return keccak.cshake256_named(data, 64, name)


def number(value, size):
    return value.to_bytes(size, "little")


def drawn(label, n, size):
    """What the tests draw their keys and identifiers from."""
    return shake_256(label + bytes([n])).digest(size)


KEYS = []


def key(n):
    """The secret and the public key of record n of the known answers."""
    if not KEYS:
        with open(KNOWN, encoding="ascii") as file:
            fields = [line.split(" = ") for line in file.read().splitlines() if " = " in line]
        secrets = [bytes.fromhex(value) for name, value in fields if name == "sk"]
        publics = [bytes.fromhex(value) for name, value in fields if name == "pk"]
        assert len(secrets) == len(publics) == 100
        assert all(len(secret) == SECRET_BYTES for secret in secrets)
        assert all(len(public) == KEY_BYTES for public in publics)
        KEYS.extend(zip(secrets, publics))
    return KEYS[n]


def public(n):
    return key(n)[1]


def named(n):
    """The digest of the n-th key, which a program names the key by."""
    return script.named(public(n))


def of_key(n):
    """The program of an output that the n-th key spends."""
    return script.code(named(n), script.CHECKSIG)


def output(amount, program):
    """An output of an amount that a program spends."""
    return number(amount, 8) + bytes([FORM_SCRIPT]) + digest(b"FlowCoin script", program)


def identifier(n):
    return drawn(b"FlowCoin transaction test id", n, 64)


CHAIN = shake_256(b"FlowCoin transaction test chain").digest(64)


class Spend:
    """An output that a transaction spends: where it is, what it holds, the
    program that is shown for it, the items given to the program and how
    old the input says it is. `locked` is the program that the output has
    the digest of, which is the one that is shown unless it is said."""

    def __init__(self, source, index, amount, program, given=b"", age=0, locked=None):
        self.source, self.index, self.amount = source, index, amount
        self.program, self.given, self.age = program, given, age
        self.locked = program if locked is None else locked


class Transaction:
    """A transaction made of what it spends, what it pays as (amount,
    program), and the numbers of the keys that sign it."""

    def __init__(self, height, spends, pays, signers=()):
        self.height = height
        self.spends = sorted(spends, key=lambda spend: (spend.source, spend.index))
        self.signers = sorted(signers, key=named)
        inputs = b"".join(spend.source + number(spend.index, 4) + number(spend.age, 4)
                          for spend in self.spends)
        self.body = (number(VERSION, 4) + number(height, 4) + number(len(spends), 4) +
                     number(len(pays), 4) + inputs +
                     b"".join(output(amount, program) for amount, program in pays))
        self.witnesses = b"".join(
            number(len(spend.program), 4) + number(len(spend.given), 4) + spend.program +
            spend.given for spend in self.spends)
        self.spent = b"".join(output(spend.amount, spend.locked) for spend in self.spends)
        self.paid = sum(amount for amount, _ in pays)
        self.held = sum(spend.amount for spend in self.spends)
        self.id = digest(b"FlowCoin transaction", self.body)
        self.covered = digest(b"FlowCoin signature", CHAIN + self.id + self.spent)

    def written(self, signatures=None):
        """All the bytes of the transaction, with the signatures that are
        given, one for each key that signs, or with none of them made."""
        if signatures is None:
            signatures = [UNSIGNED] * len(self.signers)
        assert len(signatures) == len(self.signers)
        assert all(len(signature) == SIGNATURE_BYTES for signature in signatures)
        return (self.body + number(len(self.witnesses), 4) + number(len(self.signers), 4) +
                self.witnesses + b"".join(public(n) + signature for n, signature
                                          in zip(self.signers, signatures)))

    def whole(self, signatures=None):
        """The digest of all its bytes."""
        return digest(b"FlowCoin witness", self.written(signatures))

    def may_spend(self):
        """Whether the transaction may spend what it names, if its
        signatures hold."""
        keys = [named(n) for n in self.signers]
        wanted = set()
        for spend in self.spends:
            if spend.program != spend.locked:
                return False
            spends, asked = script.run(spend.program, spend.given, self.height, spend.age, keys)
            if not spends:
                return False
            wanted |= asked
        return wanted == set(keys) and self.paid <= self.held < 2 ** 64


def id_with(n, last):
    """An identifier that differs from that of n in its last byte alone."""
    return identifier(n)[:63] + bytes([last])


T = script.T
F = script.F
TWO_OF_THREE = script.code(script.n(2), named(0), named(1), named(2), script.n(3),
                           script.CHECKMULTISIG)
SECRET = script.pattern(32, 500)
# A secret and the second key, or after a height the third key alone.
LOCK = script.code(script.IF, script.SIZE, script.n(32), script.EQUALVERIFY, script.SHAKE256,
                   script.digest(SECRET), script.EQUALVERIFY, named(1), script.CHECKSIG,
                   script.ELSE, script.n(700), script.CHECKHEIGHTVERIFY, script.DROP, named(2),
                   script.CHECKSIG, script.ENDIF)
# A key, once the output is a day old.
AGED = script.code(script.n(144), script.CHECKAGEVERIFY, script.DROP, named(3), script.CHECKSIG)
ANYONE = script.code(T)

# The cases: a name, whether the signatures are made, and the transaction.
CASES = [
    # The least that spends: one input, one output, nothing left over.
    ("one", True, Transaction(0, [Spend(identifier(0), 0, 5000, of_key(0))],
                              [(5000, of_key(1))], [0])),
    # Two keys whose inputs lie between each other: a key signs once for
    # inputs that are not neighbours.
    ("two keys", True,
     Transaction(77, [Spend(id_with(1, 0x10), 7, 300, of_key(0)),
                      Spend(id_with(1, 0x20), 0, 2 ** 40, of_key(1)),
                      Spend(id_with(1, 0x30), 1, 45, of_key(0))],
                 [(2 ** 40, of_key(2)), (300, of_key(0))], [0, 1])),
    # Outputs of one transaction, which stand in the order of their numbers
    # and not of the bytes of the numbers.
    ("one source", False,
     Transaction(0xfffffffe, [Spend(identifier(2), 65536, 1, of_key(3)),
                              Spend(identifier(2), 1, 2, of_key(3), age=5),
                              Spend(identifier(2), 2, 3, of_key(3), age=0xffffffff),
                              Spend(identifier(2), 256, 2 ** 63, of_key(4))],
                 [(1, of_key(3)), (2 ** 63, TWO_OF_THREE), (2, LOCK)], [3, 4])),
    # Two keys of three.
    ("two of three", False,
     Transaction(1, [Spend(identifier(4), 0, 900, TWO_OF_THREE)], [(899, AGED)], [2, 0])),
    ("one of three", False,
     Transaction(1, [Spend(identifier(4), 0, 900, TWO_OF_THREE)], [(899, AGED)], [1])),
    ("three of three", False,
     Transaction(1, [Spend(identifier(4), 0, 900, TWO_OF_THREE)], [(899, AGED)], [0, 1, 2])),
    # A secret and a key, and the other key after its height.
    ("a secret", False,
     Transaction(5, [Spend(identifier(5), 2, 70, LOCK, script.given(SECRET, T))],
                 [(70, ANYONE)], [1])),
    ("a secret without its key", False,
     Transaction(5, [Spend(identifier(5), 2, 70, LOCK, script.given(SECRET, T))],
                 [(70, ANYONE)], [2])),
    ("after the height", False,
     Transaction(700, [Spend(identifier(5), 2, 70, LOCK, script.given(F))], [(70, ANYONE)],
                 [2])),
    ("before the height", False,
     Transaction(699, [Spend(identifier(5), 2, 70, LOCK, script.given(F))], [(70, ANYONE)],
                 [2])),
    # An output that has to be a day old, among inputs that say other ages:
    # a program is told the age of its own input.
    ("old enough", False,
     Transaction(0, [Spend(id_with(6, 1), 0, 10, of_key(0), age=0),
                     Spend(id_with(6, 2), 0, 10, AGED, age=144),
                     Spend(id_with(6, 3), 0, 10, of_key(0), age=143)],
                 [(30, ANYONE)], [0, 3])),
    ("not old enough", False,
     Transaction(0, [Spend(id_with(6, 1), 0, 10, of_key(0), age=144),
                     Spend(id_with(6, 2), 0, 10, AGED, age=143),
                     Spend(id_with(6, 3), 0, 10, of_key(0), age=144)],
                 [(30, ANYONE)], [0, 3])),
    # A program that asks for no key, and a transaction without signatures.
    ("anyone", False, Transaction(0, [Spend(identifier(7), 0, 8, ANYONE)], [(3, of_key(0))])),
    # A signature that no program asked for.
    ("a signature too many", False,
     Transaction(0, [Spend(identifier(7), 0, 8, ANYONE)], [(3, of_key(0))], [0])),
    ("a signature of another too many", False,
     Transaction(0, [Spend(id_with(8, 1), 0, 8, of_key(1)), Spend(id_with(8, 2), 0, 8, ANYONE)],
                 [(3, of_key(0))], [1, 5])),
    # A program that is not the one of the output.
    ("another program", False,
     Transaction(0, [Spend(identifier(9), 0, 8, of_key(1), locked=of_key(0))],
                 [(3, of_key(0))], [1])),
    ("another program that spends by itself", False,
     Transaction(0, [Spend(identifier(9), 0, 8, ANYONE, locked=of_key(0))], [(3, of_key(0))])),
    # A program that does not spend, after one that does.
    ("the last program refuses", False,
     Transaction(0, [Spend(id_with(9, 1), 0, 8, ANYONE),
                     Spend(id_with(9, 2), 0, 8, script.code(F))], [(3, of_key(0))])),
    # Coins that are created: no inputs and no signatures.
    ("created", False, Transaction(1234567, [], [(5_000_000_000, of_key(5)), (1, of_key(6))])),
    ("created and none paid", False, Transaction(9, [], [])),
    # Everything spent as a fee, a coin too few, and to the coin.
    ("no outputs", False, Transaction(0, [Spend(identifier(3), 3, 99, of_key(5))], [], [5])),
    ("a coin too few", False,
     Transaction(0, [Spend(id_with(3, 1), 0, 60, of_key(5)), Spend(id_with(3, 2), 0, 40, ANYONE)],
                 [(50, ANYONE), (51, ANYONE)], [5])),
    ("to the coin", False,
     Transaction(0, [Spend(id_with(3, 1), 0, 60, of_key(5)), Spend(id_with(3, 2), 0, 40, ANYONE)],
                 [(50, ANYONE), (50, ANYONE)], [5])),
    # More than fills a block of the hash many times over, with five keys.
    # No string of the case is longer than a compiler has to take.
    ("wide", False,
     Transaction(500000, [Spend(identifier(10 + n), n * n, 1000 + n, of_key(n % 5), age=n)
                          for n in range(14)],
                 [(700 + n, of_key((3 * n + 1) % 7)) for n in range(12)], [0, 1, 2, 3, 4])),
]

KEY_COUNT = 7
CASE_KEYS = 5


def c_hex(data, indent):
    text = data.hex()
    lines = [text[i:i + 92] for i in range(0, len(text), 92)] or [""]
    return ("\n" + " " * indent).join(f'"{line}"' for line in lines)


def main():
    for message, custom, expected in keccak.NIST_CSHAKE256:
        assert keccak.cshake256_named(message, len(expected) // 2, custom).hex() == expected

    out = ["""// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

// Known answers for the tests of transactions, written by vectors.py: do
// not edit. The model there writes a transaction as transaction.h
// describes one, with the transcription of SP 800-185 that gives the
// answers of Keccak and with the model of the script language.

#ifndef TEST_TRANSACTION_VECTORS_H
#define TEST_TRANSACTION_VECTORS_H

#include <stddef.h>
#include <stdint.h>

// The keys of the tests: key n is the public and the secret key of record
// n of the known answers of the library of SQIsign, and `digest` is what
// an output holds that the key spends, the digest of the program of the
// key.
struct transaction_key_vector {
    const char *pk;
    const char *sk;
    const char *digest;
};

static const struct transaction_key_vector transaction_key_vectors[] = {"""]
    for n in range(KEY_COUNT):
        out.append("    {%s,\n     %s,\n     %s}," % (
            c_hex(public(n), 5), c_hex(key(n)[0], 5),
            c_hex(digest(b"FlowCoin script", of_key(n)), 5)))
    out.append("""};

// The chain that the transactions of the cases are signed for.
static const char transaction_chain[] =
    %s;

enum : size_t {
    // The most signatures of a case.
    TRANSACTION_CASE_KEYS = %d,
};

// A transaction. `body` is all of it up to the witnesses, `witnesses` the
// witnesses of its inputs, `spent` the outputs that its inputs name and
// `keys` the numbers of the keys that it is signed under, in the order of
// the keys. `id` is its identifier and `covered` what its signatures
// cover. `whole` is the digest of all its bytes while every byte of its
// signatures is 0x5c. `paid` is what its outputs hold together, `spends`
// whether it may spend what it names if its signatures hold, and `fee`
// what the outputs that it spends hold beyond what it pays. Where
// `is_signed` is set, the tests sign the case and verify what they signed.
struct transaction_case {
    const char *name;
    const char *body;
    const char *witnesses;
    const char *spent;
    size_t signers;
    uint8_t keys[TRANSACTION_CASE_KEYS];
    uint64_t paid;
    bool spends;
    uint64_t fee;
    const char *id;
    const char *covered;
    const char *whole;
    bool is_signed;
};

static const struct transaction_case transaction_cases[] = {""" % (c_hex(CHAIN, 4), CASE_KEYS))
    names = set()
    for name, signed, case in CASES:
        assert name not in names
        names.add(name)
        assert len(case.signers) <= CASE_KEYS
        assert all(n < KEY_COUNT for n in case.signers)
        spends = case.may_spend()
        assert spends or not signed
        assert max(len(case.body), len(case.witnesses), len(case.spent)) <= 2047, name
        fields = ['"%s"' % name, c_hex(case.body, 5), c_hex(case.witnesses, 5),
                  c_hex(case.spent, 5),
                  "%d, {%s}, UINT64_C(%d), %s, UINT64_C(%d)" % (
                      len(case.signers), ", ".join(map(str, case.signers)), case.paid,
                      "true" if spends else "false", case.held - case.paid if spends else 0),
                  c_hex(case.id, 5), c_hex(case.covered, 5), c_hex(case.whole(), 5),
                  "true" if signed else "false"]
        out.append("    {" + ",\n     ".join(fields) + "},")
        print("%-40s %s" % (name, "spends" if spends else "does not"), file=sys.stderr)
    out.append("""};

#endif""")
    print("\n".join(out))


if __name__ == "__main__":
    main()
