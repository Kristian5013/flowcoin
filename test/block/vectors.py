#!/usr/bin/env python3
# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit.

"""Writes vectors.h, the known answers of the tests of blocks.

The answers are from a model that shares nothing with the code under test.
It writes a block byte by byte as block.h describes one, and reads one by
the words of block.h and of transaction.h: a tree is joined level by
level, as the words say, and not as the code keeps it. What it does not
define itself is from the models of the modules below: cSHAKE256 from the
transcription of SP 800-185 in the generator of Keccak's answers, what a
target is from the model of the proof of work, and the bytes of a
transaction from the model of transactions.

Usage: vectors.py > vectors.h
"""

import os
import sys
from hashlib import shake_256
from itertools import count

# The models that a block stands on. Importing them is not to leave their
# compiled form in the tree.
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from script import vectors as script  # noqa: E402
from transaction import vectors as transaction  # noqa: E402
from work import vectors as work  # noqa: E402

VERSION = 1
HEADER_BYTES = 228
BYTES_MAX = 4 * 1024 * 1024
IDENTIFIED_MAX = 1024 * 1024
HALVING = 210_000
COINS = 5_000_000_000
KEY_BYTES = transaction.KEY_BYTES
SIGNATURE_BYTES = transaction.SIGNATURE_BYTES

number = transaction.number
digest = transaction.digest


def numbers(data, at, many):
    """Numbers of four bytes that follow one another."""
    return [int.from_bytes(data[at + 4 * n:at + 4 * n + 4], "little") for n in range(many)]


def header(height, previous, time, target, transactions, witnesses, nonce, version=VERSION):
    assert len(previous) == len(transactions) == len(witnesses) == 64 and len(nonce) == 16
    return (number(version, 4) + number(height, 4) + previous + number(time, 8) +
            number(target, 4) + transactions + witnesses + nonce)


def identifier(head):
    assert len(head) == HEADER_BYTES
    return digest(b"FlowCoin block", head)


def proved(head):
    """Whether a header is of this version and its identifier at most the
    target that it names."""
    target = work.target_of(numbers(head, 80, 1)[0])
    return (numbers(head, 0, 1)[0] == VERSION and target is not None and
            int.from_bytes(identifier(head), "big") <= target)


JOINED = {}


def join(left, right):
    if (left, right) not in JOINED:
        JOINED[left, right] = digest(b"FlowCoin tree", left + right)
    return JOINED[left, right]


def root(leaves):
    """The root of a tree: the leaves are joined two by two, one that has
    none beside it goes up as it is, and so on until one is left."""
    level = list(leaves)
    assert level
    while len(level) > 1:
        odd = len(level) % 2
        level = ([join(level[n], level[n + 1]) for n in range(0, len(level) - odd, 2)] +
                 level[len(level) - odd:])
    return level[0]


def root_of_bitcoin(leaves):
    """The root that Bitcoin's rule gives, which takes a leaf twice where
    it has none beside it."""
    level = list(leaves)
    while len(level) > 1:
        level += level[-1:] * (len(level) % 2)
        level = [join(level[n], level[n + 1]) for n in range(0, len(level), 2)]
    return level[0]


def transaction_bytes(data):
    """How many bytes the transaction has that `data` begins with, by its
    numbers, or None if the numbers or that many bytes are not there."""
    if len(data) < 24:
        return None
    inputs, outputs = numbers(data, 8, 2)
    witnessed = 16 + 72 * inputs + 73 * outputs
    if witnessed + 8 > len(data):
        return None
    witnesses, signatures = numbers(data, witnessed, 2)
    total = witnessed + 8 + witnesses + (KEY_BYTES + SIGNATURE_BYTES) * signatures
    return total if total <= len(data) else None


def transaction_read(data):
    """What transaction.h asks of the bytes of a transaction. Returns its
    height and the number of its inputs, or None if they are not one."""
    if transaction_bytes(data) != len(data):
        return None
    version, height, inputs, outputs = numbers(data, 0, 4)
    if version != 1:
        return None
    named = [(data[at:at + 64], numbers(data, at + 64, 1)[0])
             for at in range(16, 16 + 72 * inputs, 72)]
    if any(not one < other for one, other in zip(named, named[1:])):
        return None
    witnessed = 16 + 72 * inputs + 73 * outputs
    paid = 0
    for at in range(16 + 72 * inputs, witnessed, 73):
        amount = int.from_bytes(data[at:at + 8], "little")
        if amount == 0 or data[at + 8] != 1:
            return None
        paid += amount
    if paid >= 2 ** 64:
        return None
    witnesses, signatures = numbers(data, witnessed, 2)
    if signatures > 4096 or (inputs == 0 and signatures != 0):
        return None
    at = witnessed + 8
    end = at + witnesses
    for _ in range(inputs):
        if at + 8 > end:
            return None
        program, given = numbers(data, at, 2)
        if program > 4096 or given > 64 * 129:
            return None
        at += 8 + program + given
        if at > end:
            return None
    if at != end:
        return None
    keys = [script.named(data[at:at + KEY_BYTES])
            for at in range(end, len(data), KEY_BYTES + SIGNATURE_BYTES)]
    if any(not one < other for one, other in zip(keys, keys[1:])):
        return None
    return height, inputs


DIGESTS = {}


def digests(data):
    """The identifier of the transaction that bytes are framed as, and the
    digest of all of them."""
    if data not in DIGESTS:
        inputs, outputs = numbers(data, 8, 2)
        DIGESTS[data] = (digest(b"FlowCoin transaction", data[:16 + 72 * inputs + 73 * outputs]),
                         digest(b"FlowCoin witness", data))
    return DIGESTS[data]


def read(block):
    """Why bytes are no block, by the words of block.h, or None if they
    are one."""
    if len(block) < HEADER_BYTES + 4 or len(block) > BYTES_MAX:
        return "length"
    if not proved(block[:HEADER_BYTES]):
        return "proof"
    height = numbers(block, 4, 1)[0]
    said = numbers(block, HEADER_BYTES, 1)[0]
    if said == 0:
        return "count"
    at = HEADER_BYTES + 4
    ids, wholes = [], []
    identified = 0
    for n in range(said):
        size = transaction_bytes(block[at:])
        if size is None:
            return "bytes"
        data = block[at:at + size]
        parts = transaction_read(data)
        if parts is None:
            return "transaction"
        of_height, inputs = parts
        if (inputs == 0) != (n == 0):
            return "coins"
        if of_height > height or (n == 0 and of_height != height):
            return "height"
        # What the identifier of a transaction covers: its numbers, its
        # inputs and its outputs.
        outputs = numbers(data, 12, 1)[0]
        identified += 16 + 72 * inputs + 73 * outputs
        if identified > IDENTIFIED_MAX:
            return "identified"
        ids.append(digests(data)[0])
        wholes.append(digests(data)[1])
        at += size
    if at != len(block):
        return "left over"
    if root(ids) != block[84:148]:
        return "transactions"
    if root(wholes) != block[148:212]:
        return "witnesses"
    return None


def coins(height):
    """The new coins of a block, in the smallest unit."""
    return 0 if height == 0 else COINS >> height // HALVING


def found(height):
    return coins(height) // 10


def mine(head, wanted=True):
    """A header without its nonce, with the first nonce that makes it
    proved, or not proved, counted up from zero."""
    for n in count():
        if proved(head + number(n, 16)) == wanted:
            return head + number(n, 16)
    return None


EASY = 0x40ffffff
HARD = 0x40010000
PREVIOUS = shake_256(b"FlowCoin block test previous").digest(64)
TIME = 1_800_000_000


def block(height, written, *, rooted=None, said=None, target=EASY, time=TIME, version=VERSION,
          is_proved=True, after=b"", roots=None):
    """The bytes of a block of transactions that are given as their bytes.
    Unless it is said otherwise, its roots are those of the transactions
    that are written, it says that it has as many as there are, and its
    nonce is one that proves it."""
    rooted = written if rooted is None else rooted
    if roots is None:
        roots = ((root([digests(data)[0] for data in rooted]),
                  root([digests(data)[1] for data in rooted])) if rooted else
                 (bytes(64), bytes(64)))
    head = mine(number(version, 4) + number(height, 4) + PREVIOUS + number(time, 8) +
                number(target, 4) + roots[0] + roots[1], is_proved)
    return (head + number(len(written) if said is None else said, 4) + b"".join(written) +
            after)


def filled(length):
    """The bytes that the tests fill memory with: fill_pattern() of
    check.h."""
    return bytes((167 * n + 13) % 256 for n in range(length))


ANYONE = transaction.ANYONE
T = transaction.Transaction


def source(n):
    """The identifier of a transaction that the cases spend outputs of."""
    return shake_256(b"FlowCoin block test source" + number(n, 4)).digest(64)


def spent(n, index=0, amount=1000, program=ANYONE, given=b"", age=0):
    return transaction.Spend(source(n), index, amount, program, given, age)


def flipped(data):
    return bytes([data[0] ^ 0x01]) + data[1:]


def cases():
    """The blocks, and the bytes that are none: a name, why they are no
    block or None, and the bytes."""
    of_key = transaction.of_key
    made = T(77, [], [(500_000_000, ANYONE), (4_500_000_000, of_key(0))]).written()
    made_again = T(77, [], [(1, ANYONE)]).written()
    a = T(0, [spent(1)], [(900, ANYONE)]).written()
    b_spends = [spent(2, 3, 2000, transaction.LOCK, script.given(transaction.SECRET, script.T)),
                spent(3, 0, 50, age=7)]
    b_pays = [(1500, ANYONE), (400, of_key(1))]
    b = T(77, b_spends, b_pays).written()
    c = T(76, [spent(4, 1)], [(1, ANYONE)]).written()
    base = [made, a, b]
    ids = [digests(data)[0] for data in base]
    wholes = [digests(data)[1] for data in base]

    # The witness of an input changed, which leaves the identifier.
    b_shown = T(77, [spent(2, 3, 2000, transaction.LOCK, script.given(script.F)),
                     spent(3, 0, 50, age=7)], b_pays).written()
    assert digests(b_shown)[0] == digests(b)[0] and digests(b_shown)[1] != digests(b)[1]
    # What is no transaction: of another version, with an output of
    # nothing, and with its two inputs in each other's place.
    a_version = number(2, 4) + a[4:]
    a_nothing = a[:16 + 72] + number(0, 8) + a[16 + 72 + 8:]
    b_order = b[:16] + b[16 + 72:16 + 144] + b[16:16 + 72] + b[16 + 144:]
    for data in (a_version, a_nothing, b_order):
        assert transaction_read(data) is None and transaction_bytes(data) == len(data)

    signed_one = T(77, [spent(6, 0, 10, of_key(0))], [(10, ANYONE)], [0])
    signed_two = T(5, [spent(7, 2, 30, of_key(1)), spent(8, 0, 40, of_key(2))],
                   [(25, of_key(3)), (45, ANYONE)], [1, 2])
    signature = filled(SIGNATURE_BYTES)
    top = 0xffffffff
    return [
        # Blocks.
        ("one", None, block(1, [T(1, [], [(500_000_000, ANYONE)]).written()])),
        ("the first of a chain", None, block(0, [T(0, [], []).written()], time=0)),
        ("three", None, block(77, base)),
        ("four", None, block(77, base + [c])),
        ("proved against a target", None, block(77, base, target=HARD)),
        ("the highest numbers", None,
         block(top, [T(top, [], [(2 ** 64 - 1, ANYONE)]).written(),
                     T(top, [spent(9, top, age=top)], [(1, ANYONE)]).written(),
                     T(top - 1, [spent(10)], []).written()], time=2 ** 64 - 1)),
        ("signed", None,
         block(77, [made, signed_one.written([signature]), a,
                    signed_two.written([signature, signature])])),
        # No transaction.
        ("no transaction", "count", block(77, [], said=0)),
        ("no transaction said and one written", "count",
         block(77, [made], said=0)),
        # Which of them creates coins, and of what height they are.
        ("the first spends", "coins", block(77, [a, b])),
        ("the coins come second", "coins", block(77, [a, made, b])),
        ("coins twice", "coins", block(77, [made, a, made_again])),
        ("the coins of the block above", "height",
         block(77, [T(78, [], [(1, ANYONE)]).written(), a, b])),
        ("the coins of the block below", "height",
         block(77, [T(76, [], [(1, ANYONE)]).written(), a, b])),
        ("a transaction of the block above", "height",
         block(77, [made, a, T(78, [spent(5)], [(1, ANYONE)]).written()])),
        # The bytes and the number of the transactions.
        ("one fewer than said", "bytes", block(77, base, said=4)),
        ("one more than said", "left over", block(77, base + [c], rooted=base, said=3)),
        ("a byte after the last", "left over", block(77, base, after=b"\x00")),
        ("the last cut short", "bytes", block(77, base)[:-1]),
        ("a number alone after the last", "bytes", block(77, base, said=4, after=bytes(23))),
        ("another version of a transaction", "transaction", block(77, [made, a_version, b])),
        ("an output of nothing", "transaction", block(77, [made, a_nothing, b])),
        ("inputs out of their order", "transaction", block(77, [made, a, b_order])),
        # The roots.
        ("another root of transactions", "transactions",
         block(77, base, roots=(flipped(root(ids)), root(wholes)))),
        ("another root of witnesses", "witnesses",
         block(77, base, roots=(root(ids), flipped(root(wholes))))),
        ("the roots in each other's place", "transactions",
         block(77, base, roots=(root(wholes), root(ids)))),
        ("the roots of Bitcoin", "transactions",
         block(77, base, roots=(root_of_bitcoin(ids), root_of_bitcoin(wholes)))),
        ("the root of Bitcoin over the witnesses", "witnesses",
         block(77, base, roots=(root(ids), root_of_bitcoin(wholes)))),
        ("the last taken twice", "coins", block(77, [made, made], rooted=[made])),
        ("the last that spends taken twice", "transactions", block(77, base + [b], rooted=base)),
        ("another order", "transactions", block(77, [made, b, a], rooted=base)),
        ("an output changed", "transactions",
         block(77, [made, T(0, [spent(1)], [(901, ANYONE)]).written(), b], rooted=base)),
        ("a witness changed", "witnesses", block(77, [made, a, b_shown], rooted=base)),
        # The proof of work and the version.
        ("not proved", "proof", block(77, base, target=HARD, is_proved=False)),
        ("no target", "proof", block(77, base, target=0x41010000, is_proved=False)),
        ("a target of two bytes", "proof", block(77, base, target=0x02ffffff, is_proved=False)),
        ("another version", "proof", block(77, base, version=2, is_proved=False)),
        ("no version", "proof", block(77, base, version=0, is_proved=False)),
        # Too short to hold the number of its transactions.
        ("a header alone", "length", block(77, base)[:HEADER_BYTES]),
        ("a header and three bytes", "length", block(77, base)[:HEADER_BYTES + 3]),
    ]


def drawn_cases():
    """Blocks of one to sixteen transactions, drawn."""
    drawn = work.Drawn(b"FlowCoin block test blocks")
    blocks = []
    for many in range(1, 17):
        height = drawn.one_of([1, 2, 1000, 0xfffffffe, drawn.below(2 ** 32 - 1) + 1])
        written = [T(height, [], [(1 + drawn.below(2 ** 40), ANYONE)
                                  for _ in range(drawn.below(3))]).written()]
        for n in range(1, many):
            spends = [spent(100 * many + n, index, 1 + drawn.below(1000),
                            given=script.given(*[bytes([7 + item]) * item
                                                 for item in range(drawn.below(3))]),
                            age=drawn.below(5))
                      for index in range(1 + drawn.below(2))]
            written.append(T(drawn.one_of([0, height, height - 1, drawn.below(height + 1)]),
                             spends, [(1 + drawn.below(500), ANYONE)
                                      for _ in range(drawn.below(3))]).written())
        blocks.append(("drawn, of %d" % many, None,
                       block(height, written, time=drawn.below(2 ** 64),
                             target=drawn.one_of([EASY, EASY, 0x3fffffff, 0x40800000]))))
    return blocks


# The headers: the version, the height, the time, the target, and whether
# a nonce is looked for that proves them.
HEADERS = [
    (1, 0, 0, EASY, True),
    (1, 0x01020304, 0x0102030405060708, EASY, True),
    (1, 0xffffffff, 2 ** 64 - 1, EASY, True),
    (1, 77, TIME, HARD, True),
    (1, 77, TIME, HARD, False),
    (1, 78, TIME, 0x3fffffff, True),
    (1, 78, TIME, 0x3fffffff, False),
    (1, 79, TIME, 0x3f800000, True),
    (1, 79, TIME, 0x3f800000, False),
    (1, 80, TIME, work.HARDEST, False),
    # What is the form of no target.
    (1, 81, TIME, 0x41010000, False),
    (1, 81, TIME, 0x02ffffff, False),
    (1, 81, TIME, 0x4000ffff, False),
    (1, 81, TIME, 0, False),
    # Other versions.
    (0, 82, TIME, EASY, False),
    (2, 82, TIME, EASY, False),
    (0x100, 82, TIME, EASY, False),
    (0x01000000, 82, TIME, EASY, False),
    (0xffffffff, 82, TIME, EASY, False),
]

# How many leaves the trees of the tests have. Leaf n is 64 bytes of
# SHAKE256 over "FlowCoin block test leaf" and the number n in four bytes.
TREES = list(range(1, 34)) + [63, 64, 65, 127, 128, 129, 255, 256, 257, 511, 513, 1000]

HEIGHTS = ([0, 1, 2, 3, 0xffffffff, 0xfffffffe, 13_440_000, 13_439_999, 13_440_001] +
           [period * HALVING + step for period in list(range(1, 36)) + [63, 64, 65, 20451]
            for step in (-1, 0, 1) if period * HALVING + step < 2 ** 32])


def leaf(n):
    return shake_256(b"FlowCoin block test leaf" + number(n, 4)).digest(64)


def c_hex(data, indent, width=88):
    text = data.hex()
    lines = [text[i:i + width] for i in range(0, len(text), width)] or [""]
    return ("\n" + " " * indent).join(f'"{line}"' for line in lines)


PIECE_MAX = 2047


def pieces(data):
    """Bytes as pieces of at most PIECE_MAX bytes, each followed by so many
    bytes of the pattern: the signatures of the cases are that pattern, and
    too long to be written out."""
    run = filled(SIGNATURE_BYTES)
    listed = []
    parts = data.split(run)
    for n, part in enumerate(parts):
        cut = [part[at:at + PIECE_MAX] for at in range(0, len(part), PIECE_MAX)] or [b""]
        listed += [(piece, 0) for piece in cut[:-1]]
        listed.append((cut[-1], SIGNATURE_BYTES if n + 1 < len(parts) else 0))
    assert b"".join(piece + filled(length) for piece, length in listed) == data
    return listed


def main():
    drawn = work.Drawn(b"FlowCoin block test headers")
    out = ["""// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

// Known answers for the tests of blocks, written by vectors.py: do not
// edit. The model there writes and reads a block as block.h describes
// one, with the transcription of SP 800-185 that gives the answers of
// Keccak and with the models of the proof of work and of transactions.

#ifndef TEST_BLOCK_VECTORS_H
#define TEST_BLOCK_VECTORS_H

#include <stddef.h>
#include <stdint.h>

// A header: its parts, its bytes, its identifier, and whether it is a
// header of this version whose identifier is at most its target.
struct block_header_vector {
    uint32_t version;
    uint32_t height;
    uint64_t time;
    uint32_t target;
    const char *previous;
    const char *transactions;
    const char *witnesses;
    const char *nonce;
    const char *header;
    const char *id;
    bool proved;
};

static const struct block_header_vector block_header_vectors[] = {"""]
    seen = {True: 0, False: 0}
    for n, (version, height, time, target, wanted) in enumerate(HEADERS):
        parts = [shake_256(b"FlowCoin block test header" + bytes([n, part])).digest(64)
                 for part in range(3)]
        head = mine(number(version, 4) + number(height, 4) + parts[0] + number(time, 8) +
                    number(target, 4) + parts[1] + parts[2], wanted)
        assert head == header(height, parts[0], time, target, parts[1], parts[2], head[212:],
                              version)
        assert proved(head) == wanted
        # Where the version alone is in the way, the identifier is at most
        # the target.
        assert version == VERSION or work.target_of(target) is None or \
            int.from_bytes(identifier(head), "big") <= work.target_of(target)
        seen[wanted] += 1
        out.append("    {%d, UINT32_C(%d), UINT64_C(%d), 0x%08x,\n     %s,\n     %s,\n     %s,\n"
                   "     %s,\n     %s,\n     %s, %s}," % (
                       version, height, time, target, c_hex(parts[0], 5), c_hex(parts[1], 5),
                       c_hex(parts[2], 5), c_hex(head[212:], 5), c_hex(head, 5),
                       c_hex(identifier(head), 5), "true" if wanted else "false"))
        print("header %2d: nonce %d" % (n, int.from_bytes(head[212:], "little")),
              file=sys.stderr)
    assert seen[True] >= 6 and seen[False] >= 6
    out.append("""};

// The root of the tree of so many leaves. Leaf n is 64 bytes of SHAKE256
// over "FlowCoin block test leaf" and the number n in four bytes, its
// lowest byte first.
struct block_tree_vector {
    uint32_t leaves;
    const char *root;
};

static const struct block_tree_vector block_tree_vectors[] = {""")
    for many in TREES:
        leaves = [leaf(n) for n in range(many)]
        out.append("    {%d,\n     %s}," % (many, c_hex(root(leaves), 5)))
        if many > 2 and many & (many - 1) != 0:
            assert root(leaves) != root_of_bitcoin(leaves) or many % 2 == 0
    # A tree of three is the first two joined, and that joined with the
    # third; and one leaf is its own root.
    three = [leaf(n) for n in range(3)]
    assert root(three) == digest(b"FlowCoin tree", digest(b"FlowCoin tree", three[0] + three[1]) +
                                 three[2])
    assert root(three[:1]) == three[0]
    out.append("""};

// The new coins of a block of a height, in the smallest unit, and the
// part of them that whoever found the block may pay out.
struct block_coins_vector {
    uint32_t height;
    uint64_t coins;
    uint64_t found;
};

static const struct block_coins_vector block_coins_vectors[] = {""")
    heights = HEIGHTS + [drawn.below(2 ** 32) for _ in range(20)] + [
        drawn.below(34 * HALVING) for _ in range(40)]
    for height in heights:
        out.append("    {UINT32_C(%d), UINT64_C(%d), UINT64_C(%d)}," % (
            height, coins(height), found(height)))
    # All the coins that there will be: those of every height, of which a
    # period of halving has as many as the others, but for the first block.
    every = sum(HALVING * (COINS >> period) for period in range(64)) - COINS
    every_found = sum(HALVING * ((COINS >> period) // 10) for period in range(64)) - COINS // 10
    assert every == sum(coins(height) for height in range(1, 34 * HALVING, HALVING)) * HALVING \
        - COINS
    assert every == 2_099_994_997_690_000 and every < 21_000_000 * 100_000_000
    assert coins(33 * HALVING - 1) == 1 and coins(33 * HALVING) == 0
    print("coins: %d in all, %d found, the last in block %d" % (
        every, every_found, 33 * HALVING - 1), file=sys.stderr)
    out.append("""};

// All the coins that the blocks create together, and those of them that
// are for whoever found a block.
static const uint64_t block_coins_all = UINT64_C(%d);
static const uint64_t block_coins_all_found = UINT64_C(%d);
""" % (every, every_found))

    listed = cases() + drawn_cases()
    most = max(len(pieces(data)) for _, _, data in listed)
    out.append("""enum : size_t {
    // The most pieces of a case, and the most bytes of one.
    BLOCK_CASE_PIECES = %d,
    BLOCK_CASE_BYTES = %d,
};

// Bytes of a case: those of `bytes`, in hex, and after them `filled`
// bytes of the pattern that fill_pattern() of check.h writes, counted
// from its start.
struct block_piece {
    const char *bytes;
    size_t filled;
};

// Bytes that are a block, or are none: the pieces that they are made of,
// one after the other, and for a block the number of its transactions and
// its identifier.
struct block_case {
    const char *name;
    bool is_block;
    uint32_t count;
    const char *id;
    struct block_piece pieces[BLOCK_CASE_PIECES];
};

static const struct block_case block_cases[] = {""" % (
        most, max(len(data) for _, _, data in listed)))
    names = set()
    reasons = {}
    for name, reason, data in listed:
        assert name not in names
        names.add(name)
        assert read(data) == reason, (name, read(data))
        reasons[reason] = reasons.get(reason, 0) + 1
        is_block = reason is None
        out.append('    {"%s", %s, %d,\n     %s,\n     {%s}},' % (
            name, "true" if is_block else "false",
            numbers(data, HEADER_BYTES, 1)[0] if is_block else 0,
            c_hex(identifier(data[:HEADER_BYTES]) if is_block else b"", 5),
            ",\n      ".join("{%s, %d}" % (c_hex(piece, 7, 80), length)
                             for piece, length in pieces(data))))
        print("%-40s %s" % (name, reason or "a block"), file=sys.stderr)
    assert set(reasons) == {None, "length", "proof", "count", "bytes", "transaction", "coins",
                            "height", "left over", "transactions", "witnesses"}, reasons
    out.append("""};

#endif""")
    print("\n".join(out))


if __name__ == "__main__":
    main()
