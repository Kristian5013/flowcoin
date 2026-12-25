#!/usr/bin/env python3
# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit.

"""Writes vectors.h, the known answers of the tests of SQIsign's curves.

The answers are from a model that shares nothing with the code under test:
the numbers of the field are whole numbers of Python, and every function
here is written after the specification of SQIsign (version 3.0, section
4.4) and, where the bytes of a signature depend on a choice that the
specification leaves to its text, after the code of its authors. With
the model of the layers above it, it verifies the hundred known answers
of the submission to NIST for these parameters.

The curves of the answers are reached from the curve with A = 0 by
isogenies, each from a kernel that is drawn: so every one of them has the
points that SQIsign works with.

Usage: vectors.py > vectors.h
"""

import os
import sys
from hashlib import shake_256

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from sqisign_field import vectors as field  # noqa: E402

P = field.P
F = 664
COFACTOR = 17
COFACTOR_BITS = 5
ZERO = (0, 0)
ONE = (1, 0)

# The x of the basis of the curve with A = 0 (section 4.7 of the
# specification): P0 and Q0, each as its part without i and with i.
FIRST = [int(text, 16) for text in (
    "b66b93a890673a0d7e33340c53b6b986c1bbb905054419c400e5458a8655c166345a"
    "bc1e4d70516e0dfcd03f7cbca2a87da6ef003f9301aa1e3a662f2db25e00f57345faa3"
    "48b8c78d403891c85677b4b8d62ce",
    "900d04c251411f3be86fc8bc618b7d4caefb2a31c23b1cd9f86fcfb8cb114bf6fe9e"
    "19bca9fdd6e150b8fcca7eb7c7b71dceea11abff9da7dbab00e5d6e1dbe6b449796c96"
    "b4f2f5a5bf4e3cb04973bc3fdb8c9",
    "f4f3311a4df85d112f2ec580f3f677f1d80c2105cf9e7dea9f8b06d3b412aa14a0e1"
    "d1ae2dbf8b5d8fca950f0d355fa25cd98e4e14d58df00ada18c8453d45702ad7b8188d"
    "55a8df97c0dc87782f17e9e99452c",
    "2b3e8126b1983e58e41e2ed4ef551b7f4617364b1c3f04f072d50e9d77e5ae2ecedf"
    "5d924fe21e881a085764064bc175daa0308f13d6a1b760378c23aa4c912fe365ce0d56"
    "73b4edf297440304f2c1415d2b502")]

mul = field.mul2
sqrt = field.sqrt2
less = field.less2
norm = field.norm2
inv = field.inv2


def add(a, b):
    return ((a[0] + b[0]) % P, (a[1] + b[1]) % P)


def sub(a, b):
    return ((a[0] - b[0]) % P, (a[1] - b[1]) % P)


def neg(a):
    return (-a[0] % P, -a[1] % P)


def sqr(a):
    return mul(a, a)


def small(a, n):
    return (a[0] * n % P, a[1] * n % P)


def half(a):
    h = pow(2, -1, P)
    return (a[0] * h % P, a[1] * h % P)


def conj(a):
    return (a[0], -a[1] % P)


def times_i(a, positive):
    """i * a, or -i * a."""
    return (-a[1] % P, a[0]) if positive else (a[1], -a[0] % P)


def fp_is_square(n):
    return field.is_square(n)


def is_square(a):
    return field.is_square(norm(a))


def inv_many(xs):
    """The inverses of several at once: all zero if one is zero."""
    product = ONE
    for x in xs:
        product = mul(product, x)
    if product == ZERO:
        return [ZERO] * len(xs)
    return [inv(x) for x in xs]


# Points are (X, Z); a curve is its coefficient A with C = 1.

def a24_of(a):
    return half(half(add(a, (2, 0))))


def xdbl(pt, a24x, a24z=None):
    """ec_xDBL_A24: with a24z None the constant is normalized."""
    x, z = pt
    t0 = sqr(add(x, z))
    t1 = sqr(sub(x, z))
    t2 = sub(t0, t1)
    if a24z is not None:
        t1 = mul(t1, a24z)
    rx = mul(t0, t1)
    t0 = add(mul(t2, a24x), t1)
    return (rx, mul(t0, t2))


def xdbl_e0(pt):
    x, z = pt
    t0 = sqr(add(x, z))
    t1 = sqr(sub(x, z))
    t2 = sub(t0, t1)
    t1 = add(t1, t1)
    return (mul(t0, t1), mul(add(t1, t2), t2))


def xadd(p, q, pq):
    t0 = add(p[0], p[1])
    t1 = sub(p[0], p[1])
    t2 = add(q[0], q[1])
    t3 = sub(q[0], q[1])
    t0 = mul(t0, t3)
    t1 = mul(t1, t2)
    t2 = sqr(add(t0, t1))
    t3 = sqr(sub(t0, t1))
    return (mul(pq[1], t2), mul(pq[0], t3))


def xdbladd(p, q, pq, a24x, special=False):
    """2P and P + Q, with P - Q given; the special form leaves the last
    product by the Z of the difference out."""
    t0 = add(p[0], p[1])
    t1 = sub(p[0], p[1])
    rx = sqr(t0)
    t2 = sub(q[0], q[1])
    sx = add(q[0], q[1])
    t0 = mul(t0, t2)
    rz = sqr(t1)
    t1 = mul(t1, sx)
    t2 = sub(rx, rz)
    rx = mul(rx, rz)
    sx = mul(a24x, t2)
    sz = sub(t0, t1)
    rz = add(rz, sx)
    sx = add(t0, t1)
    rz = mul(rz, t2)
    sz = sqr(sz)
    sx = sqr(sx)
    sz = mul(sz, pq[0])
    if not special:
        sx = mul(sx, pq[1])
    return (rx, rz), (sx, sz)


def xmul(pt, k, kbits, a24x):
    r0, r1 = (ONE, ZERO), pt
    previous = 0
    for i in range(kbits - 1, -1, -1):
        bit = k >> i & 1
        if bit ^ previous:
            r0, r1 = r1, r0
        previous = bit
        r0, r1 = xdbladd(r0, r1, pt, a24x)
    if previous:
        r0, r1 = r1, r0
    return r0


def has_zero(pt):
    return pt[0] == ZERO or pt[1] == ZERO


def ladder3pt(m, p, q, pq, a24x, nbits):
    if has_zero(pq):
        return None
    x0, x1, x2 = q, p, pq
    for k in range(nbits):
        clear = (m >> k & 1) == 0
        if clear:
            x1, x2 = x2, x1
        x0, x1 = xdbladd(x0, x1, x2, a24x)
        if clear:
            x1, x2 = x2, x1
    return x1


def is_two_torsion(pt, a):
    if pt[1] == ZERO:
        return False
    t0 = sqr(add(pt[0], pt[1]))
    t1 = sqr(sub(pt[0], pt[1]))
    t2 = mul(sub(t0, t1), a)
    t1 = add(t0, t1)
    t1 = add(t1, t1)
    return pt[0] == ZERO or add(t1, t2) == ZERO


def difference_point(p, q, a):
    """The two candidates for P + Q and P - Q, as the reference orders
    them, for a curve with C = 1."""
    t0 = mul(p[0], q[0])
    t1 = mul(p[1], q[1])
    bxx = sqr(sub(t0, t1))
    bxz = add(t0, t1)
    t0 = mul(p[0], q[1])
    t1 = mul(p[1], q[0])
    bzz = add(t0, t1)
    bxz = mul(bxz, bzz)
    bzz = sqr(sub(t0, t1))
    t0 = mul(mul(t0, t1), a)
    bxz = add(bxz, add(t0, t0))
    factor = conj(bzz)
    bxx, bxz, bzz = mul(bxx, factor), mul(bxz, factor), mul(bzz, factor)
    delta = sqrt(sub(sqr(bxz), mul(bxx, bzz)))
    return (add(bxz, delta), bzz), (sub(bxz, delta), bzz)


def on_curve(x, a):
    t0 = mul(add(x, a), x)
    t0 = add(t0, ONE)
    return is_square(mul(t0, x))


def clear_cofactor(pt, a24x, f):
    pt = xmul(pt, COFACTOR, COFACTOR_BITS, a24x)
    for _ in range(F - f):
        pt = xdbl(pt, a24x)
    return pt


def find_na(a, start):
    """x(P) = n * A, for A no square: the first n from `start` on that
    gives a point."""
    x = small(a, start)
    while not on_curve(x, a):
        x = add(x, a)
    return x


def find_factor(a, start):
    """x(P) = -A / (1 + ib), for A a square."""
    n = start
    while True:
        while fp_is_square((n * n + 1) % P):
            n += 1
        b = n
        n += 1
        z = (1, b)
        t0 = sub(mul((0, b), sqr(a)), sqr(z))
        if not is_square(t0):
            return (neg(a), z)


def basis_from_hint(a, f, hint):
    """ec_curve_to_basis_2f_from_hint: (P, Q, P - Q)."""
    a24x = a24_of(a)
    if a == ZERO:
        # The fixed basis, doubled down to the order. The code of the
        # authors doubles with a formula of its own for A = 0: the points
        # are the same.
        p = ((FIRST[0], FIRST[1]), ONE)
        q = ((FIRST[2], FIRST[3]), ONE)
        for _ in range(F - f):
            p, q = xdbl(p, a24x), xdbl(q, a24x)
        _, minus = difference_point(p, q, a)
        return p, q, minus
    hint_a, hint_p = hint & 1, hint >> 1
    if hint_p == 0:
        if not hint_a:
            p = (find_na(a, 128), ONE)
            q = (neg(add(a, p[0])), ONE)
        else:
            p = find_factor(a, 128)
            q = (neg(add(mul(a, p[1]), p[0])), p[1])
    elif not hint_a:
        px = small(a, hint_p)
        p = (px, ONE)
        q = (neg(add(a, px)), ONE)
    else:
        pz = (1, hint_p)
        px = neg(a)
        p = (px, pz)
        q = (neg(add(mul(a, pz), px)), pz)
    p = clear_cofactor(p, a24x, f)
    q = clear_cofactor(q, a24x, f)
    _, minus = difference_point(p, q, a)
    return p, minus, q


def montgomery_coefficient(th):
    xx = sqr(sqr(th[0]))
    zz = sqr(sqr(th[1]))
    return add(add(xx, zz), add(xx, zz)), sub(xx, zz)


def theta_to_montgomery(th):
    """The largest of the six coefficients that a point of order four
    gives, or None."""
    ia = times_i(th[0], False)
    ib = times_i(th[1], False)
    pairs = [th, (add(th[0], th[1]), sub(th[0], th[1])), (add(ia, th[1]), add(th[0], ib))]
    tops, bottoms = zip(*[montgomery_coefficient(pair) for pair in pairs])
    inverses = inv_many(list(bottoms))
    if inverses[0] == ZERO:
        return None
    coefficients = [mul(top, bottom) for top, bottom in zip(tops, inverses)]
    coefficients += [neg(c) for c in coefficients]
    best = coefficients[0]
    for c in coefficients[1:]:
        if less(best, c):
            best = c
    return best


def isogeny_chain(a, kernel, length):
    """iso_isogeny_2chain_with_strategy: the normalized codomain of the
    isogeny of degree 2^(length - 2) with the kernel, or None."""
    a24 = (a24_of(a), ONE)
    splits, todo = [kernel], [length]
    for j in range(length // 2 - 1):
        while todo[-1] != 2:
            doublings = todo[-1] // 4 * 2 + todo[-1] % 2
            pt = splits[-1]
            for _ in range(doublings):
                pt = xdbl(pt, a24[0], a24[1])
            splits.append(pt)
            todo.append(todo[-1] - doublings)
        k = splits[-1]
        if j == 0:
            doubled = xdbl(k, a24[0])
            if not is_two_torsion(doubled, a):
                return None
            if doubled[0] == ZERO:
                return None
        t1, t2 = sqr(k[0]), sqr(k[1])
        a24 = (mul(add(t2, t1), sub(t2, t1)), sqr(t2))
        k2, k1 = add(k[0], k[1]), sub(k[0], k[1])
        k0 = add(add(t2, t2), add(t2, t2))
        splits.pop()
        todo.pop()
        moved = []
        for q in splits:
            t0 = add(q[0], q[1])
            t1 = sub(q[0], q[1])
            rx = mul(t0, k1)
            rz = mul(t1, k2)
            t0 = mul(mul(t0, t1), k0)
            t1 = add(rx, rz)
            rz = sub(rx, rz)
            t1 = sqr(t1)
            rz = sqr(rz)
            rx = add(t0, t1)
            t0 = sub(t0, rz)
            moved.append((mul(rx, t1), mul(rz, t0)))
        splits = moved
        todo = [left - 2 for left in todo]
    return theta_to_montgomery(splits[-1])


def biscalar(s0, s1, kbits, basis, a, without=None):
    """ec_biscalar_mul_verif: [s0]P + [s1]Q, or None. On its way it looks
    at eight points, which are numbered here in their order, and refuses
    a sum where one has a coordinate of zero; `without` leaves one look
    out, which shows what that look alone refuses."""
    p, q, pq = basis
    if has_zero(p) or has_zero(q) or has_zero(pq):
        return None
    mask = (1 << kbits) - 1
    s0 &= mask
    s1 &= mask
    if s0 == 0 and s1 == 0:
        return None
    x0, x1, xdiff = p, q, pq
    a24x = a24_of(a)

    def refused(look, pt):
        return look != without and has_zero(pt)

    while s0 != 0:
        if s1 < s0:
            s0, s1 = s1, s0
            x0, x1 = x1, x0
        if s1 < 4 * s0:
            s1 -= s0
            x0, xdiff = xadd(x1, x0, xdiff), x0
            if refused(0, x0):
                return None
        elif s1 % 2 == s0 % 2:
            s1 = (s1 - s0) // 2
            x0 = xadd(x1, x0, xdiff)
            x1 = xdbl(x1, a24x)
            if refused(1, x0) or refused(2, x1):
                return None
        elif s1 % 2 == 0:
            s1 //= 2
            xdiff = xadd(x1, xdiff, x0)
            x1 = xdbl(x1, a24x)
            if refused(3, xdiff) or refused(4, x1):
                return None
        else:
            s0 //= 2
            xdiff = xadd(x0, xdiff, x1)
            x0 = xdbl(x0, a24x)
            if refused(5, xdiff) or refused(6, x0):
                return None
    while s1 % 2 == 0:
        s1 //= 2
        x1 = xdbl(x1, a24x)
    if s1 != 1:
        x1 = xmul(x1, s1, kbits, a24x)
    if refused(7, x1):
        return None
    return x1


def hint_of(a):
    """The hint that TorsionBasisToHint gives for a curve: twice the
    number that the x of the first point is made with, which is the first
    that gives a point, and whether A is a square. Zero for the number
    where it has no room in seven bits."""
    if a == ZERO:
        return 0
    if not is_square(a):
        n, x = 1, a
        while not on_curve(x, a):
            n, x = n + 1, add(x, a)
        return 2 * n if n < 128 else 0
    b = 1
    while True:
        if not fp_is_square((b * b + 1) % P):
            z = (1, b)
            if not is_square(sub(mul((0, b), sqr(a)), sqr(z))):
                return 2 * b + 1 if b < 128 else 1
        b += 1


def affine(pt):
    """The x of a point, or None for the point at infinity."""
    return None if pt[1] == ZERO else mul(pt[0], inv(pt[1]))


def c_hex(data, indent):
    text = data.hex()
    lines = [text[i:i + 84] for i in range(0, len(text), 84)] or [""]
    return ("\n" + " " * indent).join(f'"{line}"' for line in lines)


def c_point(pt, indent):
    """The x of a point as hex, or an empty string for the point at
    infinity."""
    x = affine(pt)
    return c_hex(b"" if x is None else field.enc2(x), indent)


def c_number(n, size, indent):
    return c_hex(n.to_bytes(size, "little"), indent)


CHALLENGE = 256
RESPONSE = 400
WALK = 10


def main():
    drawn = field.Drawn(b"FlowCoin sqisign curve test")
    out = ["""// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

// Known answers for the tests of SQIsign's curves, written by vectors.py:
// do not edit. The model there computes with whole numbers after the
// specification, and verifies the known answers of the submission.
//
// An element of F_p^2 is its 168 bytes in hex, a point the x that it has,
// with an empty string for the point at infinity, and a number its bytes
// with the lowest first.

#ifndef TEST_SQISIGN_CURVE_VECTORS_H
#define TEST_SQISIGN_CURVE_VECTORS_H

#include <stddef.h>
#include <stdint.h>

// A curve that is reached from the one before it, the first from the
// curve with A = 0, and what is computed on it: its hint; the basis of
// order 2^258 that the hint names; 2P, P + Q and [n]P for a number of 200
// bits; P + [m]Q for a number of 256 bits; the curve that the isogeny
// with that point for its kernel leads to, which is the next curve; the
// basis of order 2^402; and [s]P + [t]Q of it for two numbers of 402 bits.
struct curve_vector {
    const char *a;
    uint8_t hint;
    const char *p;
    const char *q;
    const char *pq;
    const char *twice;
    const char *sum;
    const char *n;
    const char *multiple;
    const char *m;
    const char *kernel;
    const char *next;
    const char *wide_p;
    const char *wide_q;
    const char *wide_pq;
    const char *s;
    const char *t;
    const char *combined;
};

static const struct curve_vector curve_vectors[] = {"""]
    a = ZERO
    curves = []
    kernels = []
    for step in range(WALK):
        hint = hint_of(a)
        a24x = a24_of(a)
        p, q, pq = basis_from_hint(a, CHALLENGE + 2, hint)
        # The points of the basis have their order, and the second lies
        # over the point (0, 0).
        for pt in (p, q, pq):
            top = pt
            for _ in range(CHALLENGE + 1):
                top = xdbl(top, a24x)
            assert top[1] != ZERO and xdbl(top, a24x)[1] == ZERO
            assert (top[0] == ZERO) == (pt is q)
        n = drawn.below(2 ** 200)
        m = drawn.below(2 ** CHALLENGE)
        kernel = ladder3pt(m, p, q, pq, a24x, CHALLENGE)
        following = isogeny_chain(a, kernel, CHALLENGE + 2)
        assert following is not None and following != a
        wide = basis_from_hint(a, RESPONSE + 2, hint)
        s = drawn.below(2 ** (RESPONSE + 2))
        t = drawn.below(2 ** (RESPONSE + 2))
        combined = biscalar(s, t, RESPONSE + 2, wide, a)
        fields = [c_hex(field.enc2(a), 5), "%d" % hint, c_point(p, 5), c_point(q, 5),
                  c_point(pq, 5), c_point(xdbl(p, a24x), 5), c_point(xadd(p, q, pq), 5),
                  c_number(n, 25, 5), c_point(xmul(p, n, 200, a24x), 5), c_number(m, 32, 5),
                  c_point(kernel, 5), c_hex(field.enc2(following), 5), c_point(wide[0], 5),
                  c_point(wide[1], 5), c_point(wide[2], 5), c_number(s, 51, 5),
                  c_number(t, 51, 5), c_point(combined, 5)]
        out.append("    {" + ",\n     ".join(fields) + "},")
        curves.append((a, hint))
        kernels.append(m)
        print("curve %d: hint %d, A is %sa square" % (
            step, hint, "" if is_square(a) else "not "), file=sys.stderr)
        a = following
    assert len({hint & 1 for _, hint in curves[1:]}) == 2
    out.append("""};

// A curve of those above, by its number, with a hint that is not its
// own: the three points that come of it, and whether the isogeny from
// P + [m]Q for the number m of that curve is computed, which it is not
// from a point of another order.
struct curve_hint_vector {
    size_t curve;
    uint8_t hint;
    const char *p;
    const char *q;
    const char *pq;
    bool isogeny;
};

static const struct curve_hint_vector curve_hint_vectors[] = {""")
    refused = 0
    for index in range(1, WALK):
        a, hint = curves[index]
        for other in (hint ^ 1, hint + 2, hint + 4, 0, 1, 254, 255):
            p, q, pq = basis_from_hint(a, CHALLENGE + 2, other)
            kernel = ladder3pt(kernels[index], p, q, pq, a24_of(a), CHALLENGE)
            works = kernel is not None and isogeny_chain(a, kernel, CHALLENGE + 2) is not None
            refused += not works
            out.append("    {%d, %d,\n     %s,\n     %s,\n     %s, %s}," % (
                index, other, c_point(p, 5), c_point(q, 5), c_point(pq, 5),
                "true" if works else "false"))
    print("other hints: %d, of which %d give no isogeny" % (7 * (WALK - 1), refused),
          file=sys.stderr)
    out.append("""};
""")

    # The longest isogeny, from the first point of the fixed basis, whose
    # order is 2^664, and the shortest, from that point doubled down to
    # order sixteen.
    first = basis_from_hint(ZERO, F, 0)[0]
    longest = isogeny_chain(ZERO, first, F)
    low = first
    for _ in range(F - 4):
        low = xdbl(low, a24_of(ZERO))
    shortest = isogeny_chain(ZERO, low, 4)
    assert longest is not None and shortest is not None and longest != shortest
    out.append("""// The curves that the longest isogeny and the shortest lead to from the
// curve with A = 0: from the first point of its basis of order 2^664, and
// from that point doubled down to order sixteen.
static const char curve_longest[] =
    %s;
static const char curve_shortest[] =
    %s;
""" % (c_hex(field.enc2(longest), 4), c_hex(field.enc2(shortest), 4)))

    # Sums of multiples on points of low order, where the way to a sum
    # comes to points with a coordinate of zero and the sum is refused.
    def lowered(index, order):
        a, hint = curves[index]
        basis = basis_from_hint(a, CHALLENGE + 2, hint)
        for _ in range(CHALLENGE + 2 - order):
            basis = tuple(xdbl(pt, a24_of(a)) for pt in basis)
        return a, basis

    def table(index, order, pairs, bits):
        a, basis = lowered(index, order)
        taken, data = [], b""
        for m, n in pairs:
            point = biscalar(m, n, bits, basis, a)
            taken.append(point is not None)
            if point is not None:
                data += field.enc2(affine(point))
        packed = bytes(sum(taken[8 * k + bit] << bit for bit in range(8))
                       for k in range(len(taken) // 8))
        return taken, packed, shake_256(data).digest(64)

    small = [(m, n) for m in range(32) for n in range(32)]
    taken, packed, digest = table(3, 4, small, 5)
    print("sums on points of order 16: %d of %d refused" % (
        len(taken) - sum(taken), len(taken)), file=sys.stderr)
    assert 100 < sum(taken) < len(taken) - 100
    large = [(drawn.below(2 ** (RESPONSE + 2)), drawn.below(2 ** (RESPONSE + 2)))
             for _ in range(256)]
    taken_large, packed_large, digest_large = table(4, 10, large, RESPONSE + 2)
    print("sums on points of order 1024: %d of %d refused" % (
        len(taken_large) - sum(taken_large), len(taken_large)), file=sys.stderr)
    assert 40 < sum(taken_large) < len(taken_large) - 40
    out.append("""// Sums of multiples [m]P + [n]Q on points of low order, where the way to
// a sum comes to points with a coordinate of zero. Bit k of `taken`, the
// lowest bit of its first byte first, says whether sum k is reached, and
// `digest` is SHAKE256 with 64 bytes of output over the x of the sums that
// are, each as its 168 bytes, in their order.
//
// The first is of the basis of order 2^258 of curve 3 doubled down to
// order sixteen, with all m and n below 32, m first, as numbers of 5
// bits: sum k has m = k / 32 and n = k %% 32. The second is of that of
// curve 4 doubled down to order 1024, with the pairs of numbers of 402
// bits below.
struct curve_sums {
    const char *taken;
    const char *digest;
};

static const struct curve_sums curve_sums_small = {
    %s,
    %s};
static const struct curve_sums curve_sums_large = {
    %s,
    %s};

static const char *const curve_sums_numbers[][2] = {""" % (
        c_hex(packed, 4), c_hex(digest, 4), c_hex(packed_large, 4), c_hex(digest_large, 4)))
    for m, n in large:
        out.append("    {%s,\n     %s}," % (c_number(m, 51, 5), c_number(n, 51, 5)))
    out.append("""};
""")

    # Sums that one look at a point refuses alone. A search over all
    # pairs of numbers of eleven bits found them, on the points of order
    # sixteen; that each is one is checked here.
    alone = [(0, 83, 14), (0, 85, 14), (1, 260, 12), (1, 302, 58), (2, 2, 46), (2, 2, 62),
             (3, 494, 42), (3, 662, 42), (4, 5, 88), (4, 5, 93), (5, 110, 1258),
             (5, 118, 1346), (6, 1, 8), (6, 1, 9), (7, 0, 8), (7, 16, 0)]
    a, sixteen = lowered(3, 4)
    for look, m, n in alone:
        assert biscalar(m, n, 11, sixteen, a) is None
        for other in range(8):
            reached = biscalar(m, n, 11, sixteen, a, without=other) is not None
            assert reached == (other == look)
    assert {look for look, _, _ in alone} == set(range(8))
    out.append("""// Sums that one look at a point on the way refuses alone: the model
// reaches each without that look, and with every other. They are of the
// points of order sixteen above, for numbers of 11 bits, and a search
// over all such numbers found them. The looks are counted from nothing in
// their order: at the sum where the lesser number is taken from the
// greater; at the sum and at the double where half their difference is
// left; at the difference and at the double where the greater is halved,
// and where the lesser is; and at the point at the end.
struct curve_alone_vector {
    uint8_t look;
    uint16_t m;
    uint16_t n;
};

static const struct curve_alone_vector curve_alone_vectors[] = {""")
    for look, m, n in alone:
        out.append("    {%d, %d, %d}," % (look, m, n))
    out.append("""};
""")

    # Sums for numbers that are made for their limbs, on points of the
    # whole order, where every sum is reached.
    a, hint = curves[1]
    wide = basis_from_hint(a, RESPONSE + 2, hint)
    top = 2 ** (RESPONSE + 2)
    made = [
        (2 ** 128 + 7 * 2 ** 64 + 5, 2 ** 129 + 7 * 2 ** 64 + 3),
        (2 ** 320 + 5, 2 ** 321 + 3),
        (top // 2 - 1, top - 1),
        (top - 1, top - 1),
        (2 ** 64, 2 ** 64 + 1),
        (top // 2, 1),
        (3 * 2 ** 200, 5 * 2 ** 200),
        (7 * 2 ** 200, 21 * 2 ** 200),
    ]
    out.append("""// Sums of multiples [m]P + [n]Q of the basis of order 2^402 of curve 1,
// for numbers that are made for their limbs: two of which the lesser is
// taken from the other with a limb borrowed through one that is equal in
// both, and through four that are zero; two of ones alone; two that are
// equal; two that follow each other; a power of two with one; and two
// pairs that share the factor 2^200, after which three and five are left,
// and seven and three times seven.
struct curve_made_vector {
    const char *m;
    const char *n;
    const char *sum;
};

static const struct curve_made_vector curve_made_vectors[] = {""")
    for m, n in made:
        point = biscalar(m, n, RESPONSE + 2, wide, a)
        assert point is not None
        out.append("    {%s,\n     %s,\n     %s}," % (
            c_number(m, 51, 5), c_number(n, 51, 5), c_point(point, 5)))
    out.append("""};

#endif""")
    print("\n".join(out))


if __name__ == "__main__":
    main()
