#!/usr/bin/env python3
# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit.

"""Writes vectors.h, the known answers of the tests of SQIsign's fields.

The answers are from a model that shares nothing with the code under test:
an element of F_p is a whole number of Python below p, an element of
F_p^2 a pair of them, and every operation is what the specification of
SQIsign says it computes (version 3.0, section 4.2), with the remainder
of a division by p where the code has limbs and Montgomery's form.

Usage: vectors.py > vectors.h
"""

from hashlib import shake_256

P = 17 * 2 ** 664 - 1
BYTES = 84


class Drawn:
    """Numbers drawn from SHAKE256, the same at every run."""

    def __init__(self, label):
        self.label, self.count = label, 0

    def below(self, limit):
        self.count += 1
        data = shake_256(self.label + self.count.to_bytes(4, "little")).digest(100)
        return int.from_bytes(data, "little") % limit


def is_square(n):
    """Whether a number is a square modulo p, which zero is."""
    return n == 0 or pow(n, (P - 1) // 2, P) == 1


def mul2(a, b):
    return ((a[0] * b[0] - a[1] * b[1]) % P, (a[0] * b[1] + a[1] * b[0]) % P)


def norm2(a):
    return (a[0] * a[0] + a[1] * a[1]) % P


def inv2(a):
    over = pow(norm2(a), P - 2, P)
    return (a[0] * over % P, -a[1] * over % P)


def sqrt2(x):
    """Algorithm 4.35: the root that the specification chooses."""
    x0, x1 = x
    delta = pow(norm2(x), (P + 1) // 4, P)
    if x1 == 0:
        delta = x0
    r0 = (x0 + delta) % P
    t = 2 * r0 % P
    r1 = pow(t, (P - 3) // 4, P)
    r0 = r0 * r1 % P
    r1 = x1 * r1 % P
    if (2 * r0) ** 2 % P == t:
        return (r0, r1)
    return (r1, -r0 % P)


def less2(a, b):
    """Definition 4.2.1."""
    return (a[1], a[0]) < (b[1], b[0])


def enc(n):
    assert 0 <= n < 2 ** (8 * BYTES)
    return n.to_bytes(BYTES, "little")


def enc2(a):
    return enc(a[0]) + enc(a[1])


def c_hex(data, indent):
    text = data.hex()
    lines = [text[i:i + 84] for i in range(0, len(text), 84)]
    return ("\n" + " " * indent).join(f'"{line}"' for line in lines)


# Numbers at the edges of the limbs and of the prime.
EDGES = [0, 1, 2, 3, P - 1, P - 2, (P - 1) // 2, (P + 1) // 2, 2 ** 63, 2 ** 64 - 1, 2 ** 64,
         2 ** 64 + 1, 2 ** 128 - 1, 2 ** 320, 2 ** 640 - 1, 2 ** 640, 2 ** 640 + 1, 2 ** 664 - 1,
         2 ** 664, 16 * 2 ** 664, 17 * 2 ** 664 - 2 ** 64, 17 * 2 ** 664 - 2 ** 64 - 1,
         P - 2 ** 640, 2 ** 668, (2 ** 704) % P, (2 ** 1408) % P,
         int.from_bytes(bytes([0xff] * 80), "little"), int.from_bytes(bytes([0x55] * 83), "little")]
# Bytes that are no number of the field: the prime and what is above it.
NOT_NUMBERS = [P, P + 1, P + 2 ** 64, P + 2 ** 640, 2 ** 669, 18 * 2 ** 664, 2 ** 670,
               2 ** 672 - 1, 2 ** 672 - 2 ** 640]
DRAWN = 40


def main():
    assert P % 4 == 3 and P.bit_length() == 669 and all(pow(a, P - 1, P) == 1 for a in (2, 3, 5))
    assert all(0 <= n < P for n in EDGES) and all(P <= n < 2 ** 672 for n in NOT_NUMBERS)
    drawn = Drawn(b"FlowCoin sqisign field test")
    numbers = EDGES + [drawn.below(P) for _ in range(DRAWN)]
    out = ["""// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

// Known answers for the tests of SQIsign's fields, written by vectors.py:
// do not edit. The model there computes with whole numbers of any size
// and takes the remainder of a division by p.

#ifndef TEST_SQISIGN_FIELD_VECTORS_H
#define TEST_SQISIGN_FIELD_VECTORS_H

#include <stddef.h>
#include <stdint.h>

// Two numbers below p, as their 84 bytes in hex, and what the field makes
// of them: a + b, a - b, a * b, then a^2, -a, a / 2, a^((p - 3) / 4), 1 / a
// (zero for zero), whether a is a square, and a^((p + 1) / 4), which is a
// root of a where a is a square.
struct fp_vector {
    const char *a;
    const char *b;
    const char *sum;
    const char *difference;
    const char *product;
    const char *square;
    const char *negative;
    const char *half;
    const char *power;
    const char *inverse;
    bool is_square;
    const char *root;
};

static const struct fp_vector fp_vectors[] = {"""]
    squares = 0
    for n, a in enumerate(numbers):
        b = numbers[(7 * n + 3) % len(numbers)] if n % 5 else (P - a) % P
        squares += is_square(a)
        fields = [enc(a), enc(b), enc((a + b) % P), enc((a - b) % P), enc(a * b % P),
                  enc(a * a % P), enc(-a % P), enc(a * pow(2, -1, P) % P),
                  enc(pow(a, (P - 3) // 4, P)), enc(pow(a, P - 2, P))]
        out.append("    {" + ",\n     ".join(c_hex(field, 5) for field in fields) + ",\n     " +
                   ("true" if is_square(a) else "false") + ",\n     " +
                   c_hex(enc(pow(a, (P + 1) // 4, P)), 5) + "},")
    assert 10 < squares < len(numbers) - 10
    out.append("""};

// Bytes that are no number of the field: the prime, and numbers above it.
static const char *const fp_not_numbers[] = {""")
    for n in NOT_NUMBERS:
        out.append("    " + c_hex(enc(n), 4) + ",")
    out.append("""};

// Two elements of F_p^2, as their 168 bytes in hex, and what the field
// makes of them: a + b, a - b, a * b, then a^2, 1 / a (zero for zero),
// whether a is a square, the root of a^2 that algorithm 4.35 of the
// specification gives, the root of a that it gives where a is a square
// (what it gives otherwise is tested as no root), and whether a is below
// b in the order of definition 4.2.1.
struct fp2_vector {
    const char *a;
    const char *b;
    const char *sum;
    const char *difference;
    const char *product;
    const char *square;
    const char *inverse;
    bool is_square;
    const char *root_of_square;
    const char *root;
    bool less;
};

static const struct fp2_vector fp2_vectors[] = {""")
    small = [0, 1, 2, P - 1, P - 2, (P - 1) // 2]
    pairs = [(x, y) for x in small for y in small]
    pairs += [(drawn.below(P), drawn.below(P)) for _ in range(DRAWN)]
    # Elements with one part alone, of which the root takes another way,
    # and pairs that the order tells apart by one part only.
    pairs += [(drawn.below(P), 0) for _ in range(6)] + [(0, drawn.below(P)) for _ in range(6)]
    counts = {"square": 0, "less": 0, "second": 0}
    for n, a in enumerate(pairs):
        b = pairs[(11 * n + 5) % len(pairs)]
        if n % 7 == 3:
            b = (drawn.below(P), a[1])
        elif n % 7 == 5:
            b = a
        square = mul2(a, a)
        root_of_square = sqrt2(square)
        assert mul2(root_of_square, root_of_square) == square
        root = sqrt2(a)
        assert (mul2(root, root) == a) == is_square(norm2(a))
        counts["square"] += is_square(norm2(a))
        counts["less"] += less2(a, b)
        counts["second"] += root_of_square != a
        fields = [enc2(a), enc2(b), enc2(((a[0] + b[0]) % P, (a[1] + b[1]) % P)),
                  enc2(((a[0] - b[0]) % P, (a[1] - b[1]) % P)), enc2(mul2(a, b)), enc2(square),
                  enc2(inv2(a))]
        out.append("    {" + ",\n     ".join(c_hex(field, 5) for field in fields) + ",\n     " +
                   ("true" if is_square(norm2(a)) else "false") + ",\n     " +
                   c_hex(enc2(root_of_square), 5) + ",\n     " + c_hex(enc2(root), 5) + ",\n     " +
                   ("true" if less2(a, b) else "false") + "},")
    assert all(count > 10 for count in counts.values()), counts
    assert counts["square"] < len(pairs) - 10 and counts["less"] < len(pairs) - 10
    out.append("""};

#endif""")
    print("\n".join(out))


if __name__ == "__main__":
    main()
