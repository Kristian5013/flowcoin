#!/usr/bin/env python3
# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit.

"""Writes vectors.h, the known answers of the tests of the model.

The answers are from a model that shares nothing with the code under test.
It follows the words of model.h step by step, and takes each step from the
models of the two modules below it: a matrix of the format is the one that
the model of nvfp4 writes, in exact fractions, and a function of floats is
what the model of float32 computes in whole numbers. Only a product is
computed here anew, as a sum of whole numbers, since the fractions of the
other model take too long for the matrices of a model; the two are compared
on two products before anything is written.

Usage: vectors.py > vectors.h
"""

import os
import sys
from fractions import Fraction
from hashlib import shake_256
from operator import mul

# The models of the modules that the model stands on. Importing them is not
# to leave their compiled form in the tree.
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from float32 import vectors as floats  # noqa: E402
from nvfp4 import vectors as matrices  # noqa: E402

HEAD = 64

# The kinds of place, in the order of model.h.
KINDS = ["EMBEDDING", "QUERY", "KEY", "VALUE", "READ", "FIRST", "SECOND", "OUTPUT", "GIVEN",
         "QUERIES", "KEYS", "SHARES", "VALUES", "READING", "GIVEN_AGAIN", "SQUARES",
         "GIVEN_LAST"]
(EMBEDDING, QUERY, KEY, VALUE, READ, FIRST, SECOND, OUTPUT, GIVEN, QUERIES, KEYS, SHARES, VALUES,
 READING, GIVEN_AGAIN, SQUARES, GIVEN_LAST) = range(len(KINDS))


# Products.

# What is worked out once for a matrix, by the matrix itself, which is kept
# with it for as long as its number may be asked for.
AS_WHOLE = {}
AS_FLOATS = {}


def whole(matrix, known=AS_WHOLE):
    """The values of a matrix as whole numbers of 2^(exponent - 11): an
    element counts in halves, and a scale in units of 2^-10."""
    if id(matrix) not in known:
        table = {}
        result = []
        for i in range(matrix.rows * matrix.length):
            key = (matrix.code(i), matrix.scales[i // matrices.BLOCK])
            if key not in table:
                number = (matrices.element_value(key[0]) * matrices.scale_value(key[1])
                          * matrices.power(11))
                assert number.denominator == 1
                table[key] = int(number)
            result.append(table[key])
        known[id(matrix)] = (matrix, result)
    return known[id(matrix)][1]


def product_of(a, b):
    """The floats of the product of two matrices: each vector of the first
    with each vector of the second."""
    assert a.valid() and b.valid() and a.length == b.length
    left, right = whole(a), whole(b)
    unit = matrices.power(a.exponent + b.exponent - 22)
    result = []
    for i in range(a.rows):
        x = left[i * a.length:(i + 1) * a.length]
        for j in range(b.rows):
            total = sum(map(mul, x, right[j * b.length:(j + 1) * b.length]))
            result.append(matrices.float_bits(total * unit))
    return result


def product(a, b):
    """The product of two places: that of each term of the first with each
    term of the second, in this order, added up one after another."""
    total = None
    for one in a:
        for other in b:
            pair = product_of(one, other)
            total = pair if total is None else [floats.add(x, y) for x, y in zip(total, pair)]
    return total


def values_of(matrix, known=AS_FLOATS):
    """The values of a matrix as the bits of floats."""
    if id(matrix) not in known:
        known[id(matrix)] = (matrix, [matrices.float_bits(value) for value in matrix.values()])
    return known[id(matrix)][1]


def quantized(bits, rows, length, terms):
    """The terms of a place for its floats: the matrix nearest to them whose
    transpose is one as well, and with a second term such a matrix of the
    floats less the values of the first."""
    first = matrices.quantize_transposable(bits, rows, length)
    if terms == 1:
        return [first]
    rest = [floats.add(one, value ^ 1 << 31) for one, value in zip(bits, values_of(first))]
    return [first, matrices.quantize_transposable(rest, rows, length)]


# The way forward.

class Model:
    def __init__(self, tokens, width, hidden, terms, embedding, blocks, output):
        self.tokens, self.width, self.hidden, self.terms = tokens, width, hidden, terms
        self.embedding, self.blocks, self.output = embedding, blocks, output


def rows_of(numbers, length):
    return [numbers[at:at + length] for at in range(0, len(numbers), length)]


def normed(vectors, width):
    return [bits for row in rows_of(vectors, width) for bits in floats.norm(row)[0]]


def turned(vectors, width, context):
    """Each vector turned by the place that it has in its sequence."""
    return [bits for place, row in enumerate(rows_of(vectors, width))
            for bits in floats.turn(row, place % context, False)]


def head_of(vectors, width, context, sequence, head):
    """The numbers of one head of one sequence, `context` vectors of 64."""
    starts = [(sequence * context + place) * width + head * HEAD for place in range(context)]
    return [bits for start in starts for bits in vectors[start:start + HEAD]]


def block_forward(vectors, model, block, sequences, context):
    terms, width = model.terms, model.width
    places = sequences * context
    given = quantized(normed(vectors, width), places, width, terms[GIVEN])
    queries = turned(product(given, block[QUERY]), width, context)
    keys = turned(product(given, block[KEY]), width, context)
    values = product(given, block[VALUE])
    reading = [None] * (places * width)
    for sequence in range(sequences):
        for head in range(width // HEAD):
            asked = quantized(head_of(queries, width, context, sequence, head), context, HEAD,
                              terms[QUERIES])
            offered = quantized(head_of(keys, width, context, sequence, head), context, HEAD,
                                terms[KEYS])
            scores = rows_of(product(asked, offered), context)
            shares = [bits for place, row in enumerate(scores)
                      for bits in floats.softmax(row, -3, place + 1)]
            shared = quantized(shares, context, context, terms[SHARES])
            given_there = quantized(head_of(values, width, context, sequence, head), context,
                                    HEAD, terms[VALUES])
            read = product(shared, [term.transposed() for term in given_there])
            for place in range(context):
                at = (sequence * context + place) * width + head * HEAD
                reading[at:at + HEAD] = read[place * HEAD:(place + 1) * HEAD]
    all_read = quantized(reading, places, width, terms[READING])
    between = [floats.add(x, y) for x, y in zip(vectors, product(all_read, block[READ]))]
    again = quantized(normed(between, width), places, width, terms[GIVEN_AGAIN])
    squares = [floats.square(bits) for bits in product(again, block[FIRST])]
    squared = quantized(squares, places, model.hidden, terms[SQUARES])
    return [floats.add(x, y) for x, y in zip(between, product(squared, block[SECOND]))]


def forward(model, tokens, sequences, context):
    """The vectors as they go into each block and come out of the last, and
    the shares of the tokens at every place."""
    width = model.width
    vectors = []
    for token in tokens:
        assert token < model.tokens
        row = values_of(model.embedding[0])[token * width:(token + 1) * width]
        for term in model.embedding[1:]:
            more = values_of(term)[token * width:(token + 1) * width]
            row = [floats.add(x, y) for x, y in zip(row, more)]
        vectors += row
    kept = [vectors]
    for block in model.blocks:
        vectors = block_forward(vectors, model, block, sequences, context)
        kept.append(vectors)
    last = quantized(normed(vectors, width), sequences * context, width, model.terms[GIVEN_LAST])
    scores = rows_of(product(last, model.output), model.tokens)
    shares = [bits for row in scores for bits in floats.softmax(row, 0, model.tokens)]
    return [bits for vectors in kept for bits in vectors], shares


# The inputs of the tests.

def stream(label, numbers, count):
    return shake_256(label + bytes(numbers)).digest(count)


def drawn_floats(case, kind, block, term, count, power):
    """Floats of a matrix of a case, by their bits: whole numbers of 16 bits
    with a sign, from -32768 on, times 2^(power - 15)."""
    data = stream(b"FlowCoin model test floats", [case, kind, block, term], 2 * count)
    return [floats.made((int.from_bytes(data[2 * i:2 * i + 2], "little") - 32768)
                        * floats.power(power - 15)) for i in range(count)]


def drawn_tokens(case, count, tokens):
    data = stream(b"FlowCoin model test tokens", [case], 2 * count)
    return [int.from_bytes(data[2 * i:2 * i + 2], "little") % tokens for i in range(count)]


# How large the floats of each matrix are, as a power of two: its first
# term, and its second 4 below that.
POWERS = {EMBEDDING: 0, QUERY: -2, KEY: -2, VALUE: -2, READ: -3, FIRST: -2, SECOND: -3,
          OUTPUT: -2}


def drawn_matrix(case, kind, block, terms, rows, length):
    """The terms of a matrix of a model: the embedding as the nearest
    matrices, every other as the nearest whose transpose is a matrix."""
    quantize = matrices.quantize if kind == EMBEDDING else matrices.quantize_transposable
    return [quantize(drawn_floats(case, kind, block, term, rows * length,
                                  POWERS[kind] - 4 * term), rows, length)
            for term in range(terms)]


def drawn_model(case, tokens, width, hidden, blocks, terms):
    sizes = {QUERY: (width, width), KEY: (width, width), VALUE: (width, width),
             READ: (width, width), FIRST: (hidden, width), SECOND: (width, hidden)}
    return Model(tokens, width, hidden, terms,
                 drawn_matrix(case, EMBEDDING, 0, terms[EMBEDDING], tokens, width),
                 [{kind: drawn_matrix(case, kind, block, terms[kind], *sizes[kind])
                   for kind in sizes} for block in range(blocks)],
                 drawn_matrix(case, OUTPUT, 0, terms[OUTPUT], tokens, width))


def digest(bits):
    return shake_256(b"".join(one.to_bytes(4, "little") for one in bits)).hexdigest(32)


def terms_of(pattern):
    """The terms of every kind from a number: 1, and 2 where its bit of the
    kind is set."""
    return [1 + (pattern >> kind & 1) for kind in range(len(KINDS))]


# The cases: number, tokens, width, hidden, blocks, sequences, context and
# the pattern of the terms. The first is the smallest model there is. Then
# two heads, two sequences and two blocks, with sizes that all differ; a
# context of 128 tokens; and every kind with two terms. The next ten have
# two terms where a bit of the number of the kind is set, and where it is
# not: any two kinds differ in one of them. The last two have three of
# what the others have one or two of: heads and a context of three times
# 64 tokens, then blocks and sequences.
ALL = (1 << len(KINDS)) - 1
CASES = [
    (1, 64, 64, 64, 1, 1, 64, 0),
    (2, 192, 128, 256, 2, 2, 64, 0),
    (3, 128, 64, 192, 1, 1, 128, 0),
    (4, 64, 64, 128, 2, 1, 64, ALL),
    (5, 128, 128, 64, 1, 2, 64, ALL),
] + [(6 + 2 * bit + other, 64, 64, 64, 1, 1, 64,
      sum(1 << kind for kind in range(len(KINDS)) if (kind >> bit & 1) != other))
     for bit in range(5) for other in range(2)] + [
    (16, 64, 192, 64, 1, 1, 192, 0),
    (17, 128, 64, 128, 3, 3, 64, 0x0a5a5),
]


def check_products():
    """The products of whole numbers are those of the other model."""
    a = matrices.quantize_transposable(drawn_floats(0, 0, 0, 0, 64 * 64, 0), 64, 64)
    b = matrices.quantize_transposable(drawn_floats(0, 1, 0, 0, 128 * 64, -30), 128, 64)
    exact = [matrices.rounded(total, a.exponent + b.exponent - 20)
             for total in matrices.sums(a, b)]
    assert product_of(a, b) == exact
    assert product_of(b, a) == [exact[i * 128 + j] for j in range(128) for i in range(64)]


def main():
    check_products()
    out = ["""// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

// Known answers for the tests of the model, written by vectors.py: do not
// edit. The model there follows the words of model.h with the models of
// nvfp4 and of float32.

#ifndef TEST_MODEL_VECTORS_H
#define TEST_MODEL_VECTORS_H

#include <stddef.h>
#include <stdint.h>

// A model and its tokens are drawn from SHAKE256. The floats of a term of
// a matrix are the stream over "FlowCoin model test floats" and four
// bytes: the number of the case, the kind of the matrix as model.h counts
// it, the number of the block, which is zero for the two matrices outside
// the blocks, and the term. Two bytes give a float, the lowest first: the
// number that they are less 32768, times 2^(power - 15), where the power
// of a first term is by its kind 0 for the embedding, -3 for the read and
// the second matrix and -2 for the others, and that of a second term is 4
// less. The embedding is quantized by nvfp4_quantize() and every other
// matrix by nvfp4_quantize_transposable(). The tokens are the stream over
// "FlowCoin model test tokens" and the number of the case, two bytes for
// each, the lowest first, as a number modulo the tokens of the model.
//
// A kind has two terms where its bit of `two` is set. `vectors` and
// `shares` are SHAKE256 of what model_forward() writes, four bytes for
// each float with the lowest first, 32 bytes of it in hexadecimal.
struct model_case {
    uint8_t number;
    size_t tokens;
    size_t width;
    size_t hidden;
    size_t blocks;
    size_t sequences;
    size_t context;
    uint32_t two;
    const char *vectors;
    const char *shares;
};

static const struct model_case model_cases[] = {"""]
    for number, tokens, width, hidden, blocks, sequences, context, pattern in CASES:
        terms = terms_of(pattern)
        model = drawn_model(number, tokens, width, hidden, blocks, terms)
        vectors, shares = forward(model, drawn_tokens(number, sequences * context, tokens),
                                  sequences, context)
        out.append(f"    {{{number}, {tokens}, {width}, {hidden}, {blocks}, {sequences}, "
                   f"{context}, 0x{pattern:05x},")
        out.append(f'     "{digest(vectors)}",')
        out.append(f'     "{digest(shares)}"}},')
        AS_WHOLE.clear()
        AS_FLOATS.clear()
    out.append("};\n")
    out.append("#endif")
    print("\n".join(out))


if __name__ == "__main__":
    main()
