#!/usr/bin/env python3
# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit.

"""Writes vectors.h, the known answers of the tests of the coins.

The answers are from a model that shares nothing with the code under test:
the coins are a dictionary of Python, a block is applied to it and taken
back by the words of coins.h, and what a block, a transaction and a program
are comes from the models of those modules.

The model writes a chain, block by block, and with it blocks that the coins
have to refuse, each for one reason. After every step it says how many
coins there are and what the digest of all of them is.

A signature of SQIsign is no part of an answer: the library draws
randomness for each. So the tests of these answers check a signature by a
rule of their own, which the model shares: a signature holds if its bytes
are the pattern that the tests fill memory with, and if it is asked of the
digest that the model says its transaction is signed with.

Usage: vectors.py > vectors.h
"""

import os
import sys

# The models of the modules that the coins stand on. Importing them is not
# to leave their compiled form in the tree.
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from block import vectors as block  # noqa: E402
from keccak import vectors as keccak  # noqa: E402
from script import vectors as script  # noqa: E402
from transaction import vectors as transaction  # noqa: E402

MATURITY = 100
PIECE = 1800

number = transaction.number
digest = transaction.digest
output = transaction.output
of_key = transaction.of_key
ANYONE = transaction.ANYONE
T = transaction.Transaction
Spend = transaction.Spend
# A signature that holds by the rule of the tests, and one that does not.
HOLDS = block.filled(transaction.SIGNATURE_BYTES)
FAILS = bytes(transaction.SIGNATURE_BYTES)


class Block:
    """A block of transactions that follows a block, with the signatures
    that are said for each transaction, or those that hold."""

    def __init__(self, height, previous, transactions, signatures=None, time=block.TIME):
        self.height = height
        self.previous = previous
        self.transactions = transactions
        self.signatures = signatures or [[HOLDS] * len(t.signers) for t in transactions]
        written = [t.written(given) for t, given in zip(transactions, self.signatures)]
        roots = (block.root([block.digests(data)[0] for data in written]),
                 block.root([block.digests(data)[1] for data in written]))
        head = block.mine(number(block.VERSION, 4) + number(height, 4) + previous +
                          number(time, 8) + number(block.EASY, 4) + roots[0] + roots[1])
        self.bytes = head + number(len(written), 4) + b"".join(written)
        self.id = block.identifier(head)
        assert block.read(self.bytes) is None


class Coins:
    """The coins as coins.h describes them."""

    def __init__(self):
        self.coins = {}
        self.applied = []
        self.first = bytes(64)

    def last(self):
        return self.applied[-1][0].id if self.applied else bytes(64)

    def apply(self, made):
        """Applies a block, or says False and leaves the coins as they
        were."""
        if made.height != len(self.applied):
            return False
        if self.applied and made.previous != self.last():
            return False
        coins = dict(self.coins)
        fees = 0
        for t, signatures in list(zip(made.transactions, made.signatures))[1:]:
            held = 0
            for spend in t.spends:
                coin = coins.pop((spend.source, spend.index), None)
                if coin is None:
                    return False
                age = made.height - coin[1]
                if age < spend.age or (coin[2] and age < MATURITY):
                    return False
                # The model of a transaction is told what it spends: here it
                # has to be told what the coin is.
                assert coin[0] == output(spend.amount, spend.locked), "a case of the model"
                held += spend.amount
            if not t.may_spend():
                return False
            if any(signature != HOLDS for signature in signatures):
                return False
            fees += held - t.paid
            for n, (amount, program) in enumerate(t.pays):
                assert (t.id, n) not in coins
                coins[t.id, n] = (output(amount, program), made.height, False)
        first = made.transactions[0]
        if first.paid > block.found(made.height) + fees:
            return False
        for n, (amount, program) in enumerate(first.pays):
            assert (first.id, n) not in coins
            coins[first.id, n] = (output(amount, program), made.height, True)
        self.applied.append((made, self.coins))
        self.coins = coins
        if len(self.applied) == 1:
            self.first = made.id
        return True

    def undo(self, made):
        """Takes the last block back, if `made` is it."""
        if not self.applied or self.applied[-1][0].id != made.id:
            return False
        self.coins = self.applied.pop()[1]
        if not self.applied:
            self.first = bytes(64)
        return True

    def whole(self):
        places = sorted(self.coins, key=lambda place: place[0] + place[1].to_bytes(4, "big"))
        data = b"".join(place[0] + place[1].to_bytes(4, "big") + self.coins[place][0] +
                        number(self.coins[place][1], 4) + bytes([self.coins[place][2]])
                        for place in places)
        return keccak.cshake256_named(data, 64, b"FlowCoin coins")


def made(height, spends, pays, signers=()):
    """A transaction of the model of transactions, which is told what it
    pays so that the model here knows it too."""
    t = T(height, spends, pays, signers)
    t.pays = list(pays)
    return t


def creating(height, pays):
    return made(height, [], pays)


def coin(of, index, amount, program, given=b"", age=0, shown=None):
    """An input that names output `index` of the transaction `of`, which is
    `amount` under `program`. `shown` is the program that the input shows,
    where that is another."""
    return Spend(of.id, index, amount, program if shown is None else shown, given, age,
                 locked=program)


class Story:
    """The steps of the test: blocks applied and taken back, with what each
    step answers and where the coins then stand."""

    def __init__(self):
        self.coins = Coins()
        self.blocks = []
        self.steps = []
        self.signed = {}

    def number_of(self, one):
        for n, other in enumerate(self.blocks):
            if other is one:
                return n
        self.blocks.append(one)
        return len(self.blocks) - 1

    def step(self, what, one, undo, expect):
        if undo:
            done = self.coins.undo(one)
        else:
            # What every signed transaction of the block is signed with on
            # this chain, whether or not the block is applied.
            for t in one.transactions[1:]:
                if t.signers:
                    covers = digest(b"FlowCoin signature", self.coins.first + t.id + t.spent)
                    assert self.signed.get(t.id, covers) == covers
                    self.signed[t.id] = covers
            done = self.coins.apply(one)
        assert done == expect, what
        self.steps.append((what, undo, self.number_of(one), done, len(self.coins.applied),
                           len(self.coins.coins), self.coins.whole(), self.coins.first,
                           self.coins.last()))
        print("%-58s %s" % (what, "done" if done else "refused"), file=sys.stderr)

    def apply(self, what, one, expect=True):
        self.step(what, one, False, expect)

    def refuse(self, what, one):
        self.step(what, one, False, False)

    def undo(self, what, one, expect=True):
        self.step(what, one, True, expect)


def story():
    s = Story()
    found = block.found

    # The first block of a chain creates nothing, and nothing is there to
    # take back before it.
    first = Block(0, bytes(64), [creating(0, [])])
    s.undo("nothing to take back", first, False)
    s.refuse("a block of height one before the first", Block(1, first.id, [creating(1, [])]))
    s.refuse("a first block that pays a unit",
             Block(0, bytes(64), [creating(0, [(1, ANYONE)])]))
    s.apply("the first block", first)
    s.refuse("the first block again", first)

    # The second pays its finder: to the first key, and to anyone.
    paid = creating(1, [(found(1) - 1000, of_key(0)), (1000, ANYONE)])
    second = Block(1, first.id, [paid])
    s.refuse("a block that skips a height", Block(2, first.id, [creating(2, [])]))
    s.refuse("a block after another than the last",
             Block(1, bytes([first.id[0] ^ 1]) + first.id[1:], [paid]))
    s.refuse("a block after one whose last byte is another",
             Block(1, first.id[:63] + bytes([first.id[63] ^ 1]), [paid]))
    s.refuse("a unit more than the finder's tenth",
             Block(1, first.id, [creating(1, [(found(1) + 1, ANYONE)])]))
    s.apply("the finder's tenth", second)
    s.undo("taken back", second)
    s.undo("taken back twice", second, False)

    # The first block is taken back as any other is, and another takes its
    # place: it names what it likes as the block before it, and the chain
    # is its own.
    s.undo("the first block taken back", first)
    s.refuse("the second block with none before it", second)
    another = Block(0, block.PREVIOUS, [creating(0, [])], time=block.TIME + 1)
    s.apply("another first block", another)
    s.refuse("the second block after another first one", second)
    s.undo("that first block taken back", another)
    s.apply("the first block once more", first)
    s.apply("applied again", second)
    s.undo("another block than the last is taken back", first, False)

    # A coin that a block created is spent a hundred blocks later, and not
    # one block before. The blocks between create coins for anyone: the
    # third one two of them, which the blocks below spend.
    two = creating(2, [(600, ANYONE), (400, ANYONE)])
    third = Block(2, second.id, [two])
    s.apply("a block of two coins", third)
    before = third
    created = [paid, two]
    for height in range(3, MATURITY + 1):
        pays = [(found(height), ANYONE)]
        one = Block(height, before.id, [creating(height, pays)])
        if height == MATURITY:
            early = made(height, [coin(paid, 1, 1000, ANYONE)], [(1000, ANYONE)])
            s.refuse("a created coin spent a block too early",
                     Block(height, before.id, [creating(height, pays), early]))
        s.apply("block %d" % height, one)
        before = one
        created.append(one.transactions[0])

    # Height 101: the coin of block 1 is a hundred blocks old.
    height = MATURITY + 1
    spends = made(height, [coin(paid, 1, 1000, ANYONE)], [(700, ANYONE), (293, ANYONE)])
    s.refuse("the fee and a unit more for the finder",
             Block(height, before.id, [creating(height, [(found(height) + 8, ANYONE)]), spends]))
    s.refuse("a coin that is not there",
             Block(height, before.id,
                   [creating(height, []),
                    made(height, [Spend(spends.id, 0, 700, ANYONE)], [(700, ANYONE)])]))
    s.refuse("a coin spent twice in a block",
             Block(height, before.id,
                   [creating(height, []), spends,
                    made(height, [coin(paid, 1, 1000, ANYONE)], [(1, ANYONE)])]))
    s.refuse("a coin spent before the transaction that makes it",
             Block(height, before.id,
                   [creating(height, []),
                    made(height, [coin(spends, 0, 700, ANYONE)], [(700, ANYONE)]), spends]))
    s.refuse("a program that is not the coin's",
             Block(height, before.id,
                   [creating(height, []),
                    made(height, [coin(paid, 1, 1000, ANYONE, shown=script.code(script.T,
                                                                               script.NOP))],
                         [(1000, ANYONE)])]))
    s.refuse("more paid than the coin holds",
             Block(height, before.id,
                   [creating(height, []),
                    made(height, [coin(paid, 1, 1000, ANYONE)], [(1001, ANYONE)])]))
    # The coin of block 1 is spent, and one of what it makes is spent again
    # in the block. The two leave fees of 7 and of 100, which the finder
    # takes with the tenth, and not a unit more.
    again = made(height, [coin(spends, 1, 293, ANYONE)], [(150, of_key(1)), (43, ANYONE)])
    s.refuse("the fees of two and a unit more for the finder",
             Block(height, before.id,
                   [creating(height, [(found(height) + 108, ANYONE)]), spends, again]))
    block_101 = Block(height, before.id,
                      [creating(height, [(found(height) + 107, ANYONE)]), spends, again])
    s.apply("a coin spent, and one of its coins in the same block", block_101)
    s.undo("the block of both taken back", block_101)
    s.apply("and applied again", block_101)
    before = block_101

    # Height 102: an age that the input asks for, and signatures.
    height += 1
    old = made(height, [coin(two, 0, 600, ANYONE, age=MATURITY)], [(600, ANYONE)])
    s.refuse("an input that asks for a block more than the coin's age",
             Block(height, before.id,
                   [creating(height, []),
                    made(height, [coin(two, 0, 600, ANYONE, age=MATURITY + 1)],
                         [(600, ANYONE)])]))
    young = made(height, [coin(again, 1, 43, ANYONE, age=1)], [(43, ANYONE)])
    keyed = made(height, [coin(again, 0, 150, of_key(1))], [(150, of_key(2))], [1])
    s.refuse("a signature that does not hold",
             Block(height, before.id, [creating(height, []), keyed], [[], [FAILS]]))
    s.refuse("a spent coin spent in a later block",
             Block(height, before.id,
                   [creating(height, []),
                    made(height, [coin(paid, 1, 1000, ANYONE)], [(1000, ANYONE)])]))
    block_102 = Block(height, before.id,
                      [creating(height, [(found(height), of_key(3))]), old, young, keyed])
    s.apply("an age that is asked for, and a key that signs", block_102)

    # Another block of the same height in its place: what the first of the
    # two spent is there again, and what it made is gone.
    other = Block(height, before.id,
                  [creating(height, [(1, ANYONE)]),
                   made(height, [coin(again, 0, 150, of_key(1)), coin(two, 1, 400, ANYONE)],
                        [(500, of_key(2)), (50, ANYONE)], [1])], time=block.TIME + 1)
    s.refuse("a block beside the last", other)
    s.undo("the last block taken back", block_102)
    s.refuse("a coin of the block that was taken back",
             Block(height, before.id,
                   [creating(height, []),
                    made(height, [coin(keyed, 0, 150, of_key(2))], [(150, ANYONE)], [2])]))
    s.apply("another block in its place", other)
    s.undo("that one taken back as well", other)
    s.apply("the first of the two again", block_102)
    before = block_102

    # Height 103: two keys sign a transaction, and each of the two
    # signatures is asked for. Another transaction leaves the whole of a
    # coin to the finder, a fee as large as the tenth.
    height += 1
    burnt = made(height, [coin(created[2], 0, found(3), ANYONE)], [])
    both = made(height,
                [coin(paid, 0, found(1) - 1000, of_key(0)), coin(keyed, 0, 150, of_key(2))],
                [(found(1) - 1000, of_key(4)), (150, ANYONE)], [0, 2])
    takes = found(height) + found(3)
    s.refuse("the first of two signatures does not hold",
             Block(height, before.id, [creating(height, []), both], [[], [FAILS, HOLDS]]))
    s.refuse("the second of two signatures does not hold",
             Block(height, before.id, [creating(height, []), both], [[], [HOLDS, FAILS]]))
    s.refuse("a fee as large as the tenth, and a unit more for the finder",
             Block(height, before.id, [creating(height, [(takes + 1, ANYONE)]), burnt]))
    block_103 = Block(height, before.id,
                      [creating(height, [(takes, of_key(5))]), burnt, both])
    s.apply("two keys sign, and a fee as large as the tenth", block_103)
    return s, created[:8] + [spends, again, old, young, keyed, burnt, both,
                             block_103.transactions[0]]


def c_hex(data, indent):
    text = data.hex()
    lines = [text[i:i + 92] for i in range(0, len(text), 92)] or [""]
    return ("\n" + " " * indent).join(f'"{line}"' for line in lines)


def main():
    s, asked = story()
    out = ["""// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

// Known answers for the tests of the coins, written by vectors.py: do not
// edit. The model there keeps the coins as coins.h describes them, with
// the models of blocks, of transactions and of the script language.

#ifndef TEST_COINS_VECTORS_H
#define TEST_COINS_VECTORS_H

#include <stddef.h>
#include <stdint.h>

// The bytes of the blocks, in pieces that a compiler takes, and for each
// block which pieces it is and its identifier.
static const char *const coins_pieces[] = {"""]
    spans = []
    count = 0
    for one in s.blocks:
        pieces = [one.bytes[at:at + PIECE] for at in range(0, len(one.bytes), PIECE)]
        for piece in pieces:
            out.append("    %s," % c_hex(piece, 4))
        spans.append((count, len(pieces)))
        count += len(pieces)
    out.append("""};

struct coins_block {
    size_t first;
    size_t pieces;
    const char *id;
};

static const struct coins_block coins_blocks[] = {""")
    for one, (first, pieces) in zip(s.blocks, spans):
        out.append("    {%d, %d,\n     %s}," % (first, pieces, c_hex(one.id, 5)))
    out.append("""};

// A step: a block is applied, or taken back where `undo` is set, and that
// is done or refused. After it so many blocks are applied, the first and
// the last of them have these identifiers, and there are so many coins
// with this digest of all of them.
struct coins_step {
    const char *what;
    bool undo;
    size_t block;
    bool done;
    uint32_t blocks;
    uint64_t count;
    const char *whole;
    const char *first;
    const char *last;
};

static const struct coins_step coins_steps[] = {""")
    for what, undo, which, done, blocks, coins, whole, first, last in s.steps:
        out.append("    {\"%s\", %s, %d, %s, %d, %d,\n     %s,\n     %s,\n     %s}," % (
            what, "true" if undo else "false", which, "true" if done else "false", blocks, coins,
            c_hex(whole, 5), c_hex(first, 5), c_hex(last, 5)))
    out.append("""};

// What the signatures of a transaction cover, for every transaction of the
// blocks that is signed: its identifier, and the digest.
struct coins_signed {
    const char *id;
    const char *covered;
};

static const struct coins_signed coins_signed[] = {""")
    for one, covers in sorted(s.signed.items()):
        out.append("    {%s,\n     %s}," % (c_hex(one, 5), c_hex(covers, 5)))
    out.append("""};

// Outputs as the last step leaves them, those of the transactions that
// created the coins of the first blocks and of those that spent some: the
// identifier of a transaction, the number of an output, whether it is a
// coin, and then the height of its block, whether that block created it,
// and the output.
struct coins_place {
    const char *id;
    uint32_t index;
    bool unspent;
    uint32_t height;
    bool created;
    const char *output;
};

static const struct coins_place coins_places[] = {""")
    for place in [(t.id, n) for t in asked for n in range(len(t.pays) + 1)]:
        held = s.coins.coins.get(place)
        out.append("    {%s,\n     %d, %s, %d, %s,\n     %s}," % (
            c_hex(place[0], 5), place[1], "true" if held else "false", held[1] if held else 0,
            "true" if held and held[2] else "false", c_hex(held[0] if held else b"", 5)))
    out.append("""};

// The program of an output that anyone spends.
static const char coins_anyone[] = "%s";

#endif""" % ANYONE.hex())
    print("\n".join(out))
    print("%d steps of %d blocks, %d coins at the end" % (len(s.steps), len(s.blocks),
                                                          len(s.coins.coins)), file=sys.stderr)


if __name__ == "__main__":
    main()
