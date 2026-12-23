#!/usr/bin/env python3
# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit.

"""Writes vectors.h, the known answers of the tests of float32.

The answers are from a model that shares nothing with the code under test.
It follows the words of float32.h with integers of any size and exact
fractions. The numbers of the tables are worked out here from what they
stand for, and each function is set against the true value of what it
computes, within the error that is stated for it.

Usage: vectors.py > vectors.h
"""

import math
from fractions import Fraction
from hashlib import shake_256
from math import factorial, isqrt

LARGEST = 0x7F7FFFFF
GROUP = 64
PAIRS = 32


def power(exponent):
    return Fraction(2) ** exponent


# A float as float32.h takes it.

def parts(bits):
    """The sign, the mantissa and the exponent field of a float: one whose
    field is zero is zero, and one that is not finite is the largest."""
    field = bits >> 23 & 255
    if field == 0:
        return 0, 0, 0
    if field == 255:
        return bits >> 31, 0xFFFFFF, 254
    return bits >> 31, bits & 0x7FFFFF | 0x800000, field


def value(bits):
    sign, mantissa, field = parts(bits)
    return (-1) ** sign * mantissa * power(field - 150)


def made(number):
    """The bits of the float that a number becomes: the nearest one, of two
    that are equally near the one whose last bit is zero; zero where that is
    below the smallest normal float, and the largest float beyond it."""
    number = Fraction(number)
    if number == 0:
        return 0
    sign = 1 if number < 0 else 0
    magnitude = abs(number)
    exponent = magnitude.numerator.bit_length() - magnitude.denominator.bit_length()
    if power(exponent) > magnitude:
        exponent -= 1
    scaled = magnitude / power(exponent - 23)
    mantissa = scaled.numerator // scaled.denominator
    rest = scaled - mantissa
    if rest > Fraction(1, 2) or (rest == Fraction(1, 2) and mantissa % 2 == 1):
        mantissa += 1
    if mantissa == 1 << 24:
        mantissa >>= 1
        exponent += 1
    field = exponent + 127
    if field < 1:
        return 0
    if field > 254:
        return sign << 31 | LARGEST
    return sign << 31 | field << 23 | mantissa - (1 << 23)


def signed(sign, magnitude):
    return -magnitude if sign else magnitude


# Numbers to many places, as integers in units of 2^-PLACES, for the
# constants and for the true values.

PLACES = 200
ONE = 1 << PLACES


def fixed(fraction):
    return fraction.numerator * ONE // fraction.denominator


def arctan_inverse(n):
    """The arc tangent of 1/n."""
    total, term, k = 0, ONE // n, 0
    while term:
        total += (term // (2 * k + 1)) * (-1) ** k
        term //= n * n
        k += 1
    return total


PI = 4 * (4 * arctan_inverse(5) - arctan_inverse(239))
LN2 = sum(ONE // (k << k) for k in range(1, PLACES + 10))


def exp_fixed(x):
    """e to the power of a number that is given as such an integer."""
    whole = x // ONE if x >= 0 else -((-x + ONE - 1) // ONE)
    rest = x - whole * ONE
    total, term, k = 0, ONE, 0
    while term:
        total += term
        k += 1
        term = term * rest // ONE // k
    e = sum(ONE // factorial(k) for k in range(60))
    for _ in range(abs(whole)):
        total = total * e // ONE if whole > 0 else total * ONE // e
    return total


def sine_cosine(x):
    """The sine and the cosine of such a number of any size."""
    x %= 2 * PI
    sine, cosine, term, k = 0, 0, ONE, 0
    while term:
        if k % 2 == 0:
            cosine += term * (-1) ** (k // 2)
        else:
            sine += term * (-1) ** (k // 2)
        k += 1
        term = term * x // ONE // k
    return sine, cosine


def root(number, n):
    """The n-th root of such a number, to its last place."""
    scaled = number << (PLACES * (n - 1))
    low, high = 0, 1 << (scaled.bit_length() // n + 1)
    while low < high:
        middle = (low + high + 1) // 2
        if middle ** n <= scaled:
            low = middle
        else:
            high = middle - 1
    return low


def rounded(number, places):
    """Such a number as an integer in units of 2^-places, the nearest."""
    return (number + (1 << (PLACES - places - 1))) >> (PLACES - places)


# The constants of float32.c, each from what it stands for.

# The part of a turn by which pair i of a head turns from one place to the
# next: 10000^(-i/32) radians, in units of 2^-64 of a turn.
TURNS = [rounded(ONE * ONE // root(10 ** i * ONE, 8) * ONE // (2 * PI), 64)
         for i in range(PAIRS)]

# The sine and the cosine of t eighths of a turn as sums of powers of t: the
# terms of their series, in units of 2^-32.
SINE = [rounded((PI // 4) ** (2 * k + 1) // ONE ** (2 * k) // factorial(2 * k + 1), 32)
        for k in range(6)]
COSINE = [rounded((PI // 4) ** (2 * k) // ONE ** (2 * k - 1) // factorial(2 * k), 32)
          for k in range(1, 6)]

# 2^-(i/256) in units of 2^-31, the logarithm of e to the base two in units
# of 2^-31, and the natural logarithm of two in units of 2^-32.
POWERS = [rounded(ONE * ONE // root(ONE << i, 256), 31) for i in range(256)]
LOG2_E = rounded(ONE * ONE // LN2, 31)
LN_2 = rounded(LN2, 32)


# The functions.

def add(a, b):
    return made(value(a) + value(b))


def square(a):
    return made(max(value(a), 0) ** 2)


def norm(row):
    """A vector divided by its root mean square, and one over that."""
    taken = [parts(bits) for bits in row]
    fields = [field for _, mantissa, field in taken if mantissa]
    if not fields:
        return [0] * len(row), 0
    top = max(fields)
    total = sum(mantissa * mantissa >> 2 * (top - field) for _, mantissa, field in taken)
    count = len(row)
    assert 1 <= count <= 1 << 16
    quotient = (count << (63 - count.bit_length())) // (total >> (total.bit_length() - 32))
    k = count.bit_length() - total.bit_length() - 31
    odd = k % 2
    r = isqrt(quotient << (32 - odd))
    half = (k - 32 + odd) // 2
    out = {one: made(signed(one[0], one[1] * r) * power(half + one[2] - top))
           for one in set(taken)}
    return [out[one] for one in taken], made(r * power(half - top + 150))


def sine_cosine_of(phase):
    """The cosine and the sine of a part of a turn that is given in units of
    2^-64, each as a sign and a magnitude in units of 2^-32."""
    u = phase >> 32
    octant, t = u >> 29, (u & ((1 << 29) - 1)) << 3
    if octant % 2:
        t = (1 << 32) - t
    z = t * t >> 32
    inner = SINE[5]
    for term in reversed(SINE[:5]):
        inner = term - (z * inner >> 32)
    sine = t * inner >> 32
    inner = COSINE[4]
    for term in reversed(COSINE[:4]):
        inner = term - (z * inner >> 32)
    cosine = (1 << 32) - (z * inner >> 32)
    if octant in (1, 2, 5, 6):
        sine, cosine = cosine, sine
    return (octant in (2, 3, 4, 5), cosine), (octant >= 4, sine)


def turn(row, place, back):
    """A vector whose pairs are turned by the angles of a place."""
    assert len(row) % GROUP == 0
    out = []
    for at in range(0, len(row), 2):
        (c_sign, c), (s_sign, s) = sine_cosine_of(place * TURNS[at // 2 % PAIRS] % (1 << 64))
        s_sign ^= back
        (a_sign, a, a_field), (b_sign, b, b_field) = parts(row[at]), parts(row[at + 1])
        top = max(a_field, b_field)

        def term(sign, mantissa, field, other_sign, other):
            return signed(sign ^ other_sign, mantissa * other >> (top - field))

        first = term(a_sign, a, a_field, c_sign, c) - term(b_sign, b, b_field, s_sign, s)
        second = term(a_sign, a, a_field, s_sign, s) + term(b_sign, b, b_field, c_sign, c)
        out += [made(first * power(top - 182)), made(second * power(top - 182))]
    return out


def as_fixed(bits, shift):
    """A float times 2^shift in units of 2^-26, cut off toward zero, and no
    further from zero than 2^62 of them."""
    sign, mantissa, field = parts(bits)
    places = field + shift - 124
    if places > 38:
        magnitude = 1 << 62 if mantissa else 0
    elif places >= 0:
        magnitude = mantissa << places
    else:
        magnitude = mantissa >> -places
    return signed(sign, magnitude)


def exponential(below):
    """e to the power of minus a number that is given in units of 2^-26, in
    units of 2^-32."""
    if below >= 1 << 32:
        return 0
    t = below * LOG2_E
    whole, part = t >> 57, t & ((1 << 57) - 1)
    rest = part >> 17 & 0xFFFFFFFF
    w = rest * LN_2 >> 40
    polynomial = (1 << 32) - w + (w * w >> 33)
    return (POWERS[part >> 49] * polynomial >> 31) >> whole


def softmax(row, shift, taken):
    """The shares of the first `taken` scores of a row, and zeros."""
    scores = [as_fixed(bits, shift) for bits in row[:taken]]
    largest = max(scores)
    terms = [exponential(largest - score) for score in scores]
    total = sum(terms)
    width = total.bit_length()
    reciprocal = (1 << 62) // (total >> (width - 32))
    out = {term: made(term * reciprocal * power(-30 - width)) for term in set(terms)}
    return [out[term] for term in terms] + [0] * (len(row) - taken)


# The checks of the model against the true values.

def check_constants():
    assert POWERS[0] == 1 << 31 and POWERS[128] == rounded(root(ONE // 2, 2), 31)
    assert LOG2_E == 0xB8AA3B29 and LN_2 == 0xB17217F8
    # Against the floats of this machine, which hold fifteen digits.
    for i, turns in enumerate(TURNS):
        assert abs(turns / 2 ** 64 * 2 * math.pi * 10000 ** (i / 32) - 1) < 1e-14
    for k, term in enumerate(SINE):
        assert abs(term / 2 ** 32 - (math.pi / 4) ** (2 * k + 1) / factorial(2 * k + 1)) < 2e-10
    for k, term in enumerate(COSINE, 1):
        assert abs(term / 2 ** 32 - (math.pi / 4) ** (2 * k) / factorial(2 * k)) < 2e-10
    for i, value_of in enumerate(POWERS):
        assert abs(value_of / 2 ** 31 - 2 ** (-i / 256)) < 4e-10


def check_turn():
    """The cosine and the sine at the ends of every eighth of a turn and at
    drawn angles, to 2^-30: they are those of the upper 32 bits of the part
    of a turn, which float32_all.c has for every one of them."""
    worst = 0
    phases = [i << 61 for i in range(8)] + [(i << 61) - 1 & (1 << 64) - 1 for i in range(8)]
    phases += [(i << 61) + (1 << 32) for i in range(8)]
    phases += [0x9E3779B97F4A7C15 * i % (1 << 64) for i in range(1, 2000)]
    for phase in phases:
        (c_sign, c), (s_sign, s) = sine_cosine_of(phase)
        assert c <= 1 << 32 and s <= 1 << 32
        sine, cosine = sine_cosine((phase >> 32 << 32) * 2 * PI >> 64)
        worst = max(worst, abs(signed(c_sign, c) * (ONE >> 32) - cosine),
                    abs(signed(s_sign, s) * (ONE >> 32) - sine))
    assert worst < ONE >> 30, worst.bit_length() - PLACES
    return worst


def check_turned(row, place, back, out):
    """A pair keeps its length within 2^-23 of it, and with the true cosine
    and sine of the angle of a place below 2^32 an output is the true one
    within 2^-23 of itself and 2^-27 of the length."""
    near, far = (1 - power(-23)) ** 2, (1 + power(-23)) ** 2
    for at in range(0, len(row), 2):
        a, b = value(row[at]), value(row[at + 1])
        fields = [bits >> 23 & 255 for bits in row[at:at + 2]]
        # Away from the smallest floats and from the largest.
        if not all(field == 0 or 40 <= field <= 250 for field in fields):
            continue
        first, second = value(out[at]), value(out[at + 1])
        length = a * a + b * b
        assert near * length <= first * first + second * second <= far * length, at
        if place >= 1 << 32:
            continue
        index = at // 2 % PAIRS
        angle = place * ONE * ONE // root(10 ** index * ONE, 8)
        sine, cosine = sine_cosine(angle)
        sine, cosine = Fraction(-sine if back else sine, ONE), Fraction(cosine, ONE)
        apart = power(-27) * (abs(a) + abs(b))
        true = a * cosine - b * sine
        assert abs(first - true) <= power(-23) * abs(true) + apart, at
        true = a * sine + b * cosine
        assert abs(second - true) <= power(-23) * abs(true) + apart, at


def check_exponential():
    """e to a power to 2^-28, as float32_all.c has it for every power, and
    never more for a number that is larger."""
    belows = [0, 1, 2, 3, 1 << 17, (1 << 17) - 1, (1 << 26) - 1, 1 << 26, (1 << 26) + 1]
    belows += [0x9E3779B97F4A7C15 * i % (1 << 31) for i in range(1, 3000)]
    for below in belows:
        true = exp_fixed(-(below << (PLACES - 26)))
        got = exponential(below) << (PLACES - 32)
        assert abs(got - true) < ONE >> 28, below
        assert exponential(below + 1) <= exponential(below)
    assert exponential(0) == 1 << 32
    assert exponential(1 << 32) == 0 and exponential((1 << 32) - 1) == 0


def check_norm(row, out, scale):
    """Every output is its float over the root mean square of the vector
    within 2^-23 of it, and the scale one over that root likewise; of long
    vectors the first 2000 distinct floats are looked at."""
    taken = [parts(bits) for bits in row]
    # In units of 2^-298, the square of the last place of the smallest
    # float.
    total = sum(mantissa * mantissa << 2 * (field - 1)
                for _, mantissa, field in taken if mantissa)
    count = len(row)
    if total == 0:
        assert out == [0] * count and scale == 0
        return
    near, far = (1 - power(-23)) ** 2, (1 + power(-23)) ** 2
    smallest, largest = power(-252), value(LARGEST) ** 2
    seen = set()
    for one, bits in zip(taken, out):
        sign, mantissa, field = one
        if mantissa == 0:
            assert bits == 0
            continue
        if one in seen or len(seen) == 2000:
            continue
        seen.add(one)
        true = Fraction((mantissa * mantissa << 2 * (field - 1)) * count, total)
        if bits == 0:
            assert true < smallest
            continue
        assert bits >> 31 == sign and near * true <= value(bits) ** 2 <= far * true
    true = Fraction(count << 298, total)
    if scale == 0:
        assert true < smallest
    elif scale == LARGEST:
        assert true >= largest * near
    else:
        assert near * true <= value(scale) ** 2 <= far * true


def check_softmax(row, shift, taken, out):
    """The shares come to one within 2^-23, and where no score is further
    from zero than 2^36 they stand to each other as e to the powers of
    their scores, within 2^-22 of the largest; of long rows the first 500
    distinct scores are looked at."""
    assert out[taken:] == [0] * (len(row) - taken)
    assert all(bits >> 31 == 0 for bits in out)
    total = sum((bits & 0x7FFFFF | 0x800000) << (bits >> 23) - 1 for bits in out if bits)
    assert abs(total - (1 << 149)) <= 1 << 126, total
    scores = {bits: value(bits) * power(shift) for bits in set(row[:taken])}
    if any(abs(score) > 1 << 36 for score in scores.values()):
        return
    best = max(range(taken), key=lambda j: scores[row[j]])
    top = value(out[best])
    seen = set()
    for j in range(taken):
        if row[j] in seen or len(seen) == 500:
            continue
        seen.add(row[j])
        distance = scores[row[best]] - scores[row[j]]
        ratio = Fraction(exp_fixed(-fixed(distance)), ONE) if distance < 64 else 0
        assert abs(value(out[j]) - top * ratio) <= power(-22) * top, j


def float_of(number):
    """The bits of the float nearest to a number."""
    return made(Fraction(number))


def check_rows():
    """Rows that are made to be the hardest for what is said of the norm
    and of the shares: one large float among many small ones, floats that
    are all the same, and sums on both sides of a power of two."""
    for count in (1, 2, 3, 64, 4096, 65536):
        for down in (0, 1, 4, 7, 8, 9, 12, 23, 24, 25, 40):
            for small in (0x7FFFFF, 0x000000, 0x35A7C3):
                for top in (254, 200, 127, 60, 41):
                    row = [top << 23] + [(top - down) << 23 | small | 1 << 31] * (count - 1)
                    out, scale = norm(row)
                    check_norm(row, out, scale)
        row = [0x7F7FFFFF] * count
        check_norm(row, *norm(row))
        row = [0x00800000] + [0] * (count - 1)
        check_norm(row, *norm(row))
    for bits in (0x3F800000, 0xBF800000, 0x00800000, 0x7F7FFFFF, 0xC2F6E979, 0x7FC00000):
        assert norm([bits])[0] == [0x3F800000 | bits & 0x80000000]
    # One score that is the largest, and others that lie below it by so
    # much that their powers are of every size down to one unit and none.
    belows = [0, power(-26), Fraction(1, 370), Fraction(1, 3), 1, 3, Fraction(1109, 200),
              Fraction(1109, 100), 20, Fraction(2218, 100), Fraction(2219, 100), 23, 63, 64, 65]
    for count in (1, 2, 3, 64, 65, 4096, 65536):
        for below in belows:
            for at in (0, 5):
                row = [float_of(at)] + [float_of(at - below)] * (count - 1)
                check_softmax(row, 0, count, softmax(row, 0, count))
    row = [0] + [float_of(Fraction(-2218, 100))] * ((1 << 20) - 1)
    check_softmax(row, 0, len(row), softmax(row, 0, len(row)))
    # Shares of scores that are all the same are one over their number.
    for count in (1, 2, 3, 5, 64, 1000, 65536):
        row = [float_of(-7)] * count
        out = softmax(row, 3, count)
        assert out == [float_of(Fraction(1, count))] * count, count
        check_softmax(row, 3, count, out)
    # Scores beyond what is taken count as 2^36, of their sign; the float
    # before 2^36 is 4096 below it.
    row = [float_of(1 << 40), float_of(1 << 36), float_of(-(1 << 50)), float_of((1 << 36) - 4096)]
    assert softmax(row, 0, 4) == [float_of(Fraction(1, 2))] * 2 + [0, 0]
    assert softmax(row[2:], -1, 2) == [0, float_of(1)]
    # Pairs of which one output comes to nearly nothing, pairs of floats
    # far apart, and places of every size.
    drawn = drawn_floats(200, 64 * 40, 100, 60, 10)
    for number, place in enumerate([0, 1, 2, 3, 63, 64, 1000, 65535, (1 << 32) - 1, 1 << 32,
                                    (1 << 63) + 12345, (1 << 64) - 1]):
        row = drawn[64 * number:64 * number + 64]
        for back in (False, True):
            check_turned(row, place, back, turn(row, place, back))
        # At the place zero nothing turns: a pair stays as it is, where its
        # floats are no more than 32 exponents apart or one is zero.
        still = turn(turn(row, 0, False), 0, True)
        for at in range(0, 64, 2):
            fields = [bits >> 23 & 255 for bits in row[at:at + 2]]
            if 0 in fields or abs(fields[0] - fields[1]) <= 32:
                assert still[at:at + 2] == [bits if bits & 0x7F800000 else 0
                                            for bits in row[at:at + 2]]
    for place in (1, 7, 1000, 123456789):
        row = []
        for pair in range(PAIRS):
            angle = place * ONE * ONE // root(10 ** pair * ONE, 8)
            sine, cosine = sine_cosine(angle)
            # (a, b) with a cos - b sin near nothing: a = sin, b = cos.
            row += [float_of(Fraction(sine, ONE) * 1000), float_of(Fraction(cosine, ONE) * 1000)]
        for back in (False, True):
            check_turned(row, place, back, turn(row, place, back))


# The inputs of the tests, and what is written.

def drawn_floats(number, count, low, span, zeros):
    """Floats by their bits, drawn from SHAKE256 over a label and a byte:
    five bytes for each. The first four are a word r, the lowest byte first,
    which gives the sign, the mantissa and the exponent field
    low + (r >> 23 & 255) % span. The float is a zero of its sign where the
    fifth byte is below `zeros`."""
    data = shake_256(b"FlowCoin float32 test floats" + bytes([number])).digest(5 * count)
    out = []
    for i in range(count):
        r = int.from_bytes(data[5 * i:5 * i + 4], "little")
        bits = r & 0x807FFFFF | (low + (r >> 23 & 255) % span) << 23
        out.append(bits & 0x80000000 if data[5 * i + 4] < zeros else bits)
    return out


def digest(floats):
    return shake_256(b"".join(bits.to_bytes(4, "little") for bits in floats)).hexdigest(32)


# Mantissas without their highest bit: the least and the most, their
# neighbours, the middle, and one of alternating bits.
PATTERNS = [0x000000, 0x7FFFFF, 0x000001, 0x400000, 0x7FFFFE, 0x2AAAAA]
BASES = [1, 100, 227]
APART = 28


def swept_sums():
    """Sums of floats whose exponents are up to 27 apart, at the lower end
    of the exponents, in their middle and at the upper end."""
    out = []
    for base in BASES:
        for apart in range(APART):
            for high in PATTERNS:
                for low in PATTERNS:
                    for signs in range(4):
                        a = (signs & 1) << 31 | (base + apart) << 23 | high
                        b = (signs >> 1) << 31 | base << 23 | low
                        out += [add(a, b), add(b, a)]
    return out


def swept_squares():
    """The squares of floats of every exponent."""
    return [square(sign << 31 | field << 23 | pattern)
            for field in range(1, 255) for pattern in PATTERNS for sign in range(2)]


ONE_FLOAT = 0x3F800000
INFINITY = 0x7F800000
NAN = 0x7FC00000
MINUS = 0x80000000

# Pairs of floats whose sums are about what a float counts as.
SUMMED = [
    (0, 0), (MINUS, MINUS), (MINUS, 0), (ONE_FLOAT, 0), (0, ONE_FLOAT | MINUS),
    (ONE_FLOAT, ONE_FLOAT | MINUS), (0x00000001, ONE_FLOAT), (0x007FFFFF, 0x807FFFFF),
    (0x007FFFFF, 0x00800000), (INFINITY, ONE_FLOAT), (INFINITY | MINUS, ONE_FLOAT),
    (INFINITY, INFINITY | MINUS), (NAN, NAN), (NAN | MINUS, 0x7FFFFFFF), (LARGEST, LARGEST),
    (LARGEST | MINUS, LARGEST | MINUS), (LARGEST, 0x73000000), (LARGEST, 0x73000001),
    (0x00800001, 0x80800000), (0x00800000, 0x00800000), (0x00FFFFFF, 0x80800000),
    (0x4B800000, ONE_FLOAT), (0x4B800001, ONE_FLOAT), (0x4B800000, 0x40400000),
]
SQUARED = [0, MINUS, ONE_FLOAT, ONE_FLOAT | MINUS, 0x00000001, 0x007FFFFF, INFINITY,
           INFINITY | MINUS, NAN, LARGEST, 0x00800000, 0x1FFFFFFF, 0x20000000, 0x5F7FFFFF,
           0x5F800000, 0x3FB504F3, 0x3FB504F4]

# Drawn floats for the sum and the square: the number of the floats, how
# many pairs, and the three parameters of drawn_floats.
DRAWN = [
    (1, 4096, 100, 50, 16),
    (2, 4096, 1, 254, 8),
    (3, 4096, 125, 4, 0),
    (4, 4096, 0, 256, 0),
]

# Vectors for float32_norm: number, vectors, length and the parameters.
NORMED = [
    (11, 3, 64, 124, 4, 0),
    (12, 2, 128, 100, 40, 26),
    (13, 1, 4096, 120, 8, 5),
    (14, 4, 64, 1, 254, 0),
    (15, 2, 192, 127, 1, 128),
    (16, 1, 65536, 110, 30, 0),
    (17, 5, 1, 120, 10, 0),
    (18, 3, 7, 100, 30, 60),
    (19, 2, 64, 120, 4, 256),
    (20, 2, 1000, 0, 256, 0),
]

# Vectors for float32_turn: number, vectors, length, first place, period,
# whether the turn goes back, and the parameters.
TURNED = [
    (31, 4, 64, 0, 4, 0, 120, 10, 0),
    (32, 8, 128, 0, 3, 0, 120, 10, 10),
    (33, 2, 192, 1000, 2, 1, 110, 30, 0),
    (34, 3, 64, (1 << 40) + 12345, 5, 0, 1, 254, 20),
    (35, 3, 64, (1 << 64) - 2, 7, 1, 120, 10, 0),
    (36, 64, 64, 0, 64, 0, 124, 6, 0),
    (37, 2, 64, 77, 1, 0, 0, 256, 0),
]

# Scores for float32_softmax: number, rows, length, the power of two that
# the scores are taken times, whether a row has its first scores alone, and
# the parameters.
SHARED = [
    (51, 64, 64, -3, 1, 125, 6, 0),
    (52, 4, 256, 0, 0, 120, 10, 0),
    (53, 128, 64, -3, 1, 100, 50, 20),
    (54, 3, 1000, 0, 0, 127, 4, 0),
    (55, 2, 64, 30, 0, 130, 20, 0),
    (56, 2, 64, -64, 0, 100, 80, 0),
    (57, 4, 1, 0, 1, 120, 10, 0),
    (58, 2, 64, 0, 0, 0, 256, 0),
    (59, 2, 64, 64, 1, 60, 10, 0),
]

# Vectors of floats that are all the same, for float32_norm(): the float
# and the length.
SAME = [(LARGEST, 65536), (0x00800000, 65536), (LARGEST, 1), (0x00800000, 1), (ONE_FLOAT, 3),
        (0xC0200000, 1000), (NAN, 7), (0x00000001, 5), (0x3F800001, 65535), (0xFF800000, 2),
        (0x7F000000, 4), (0x01000000, 4096), (0x3EAAAAAB, 3)]

# Vectors of one float and others that are all the same, with the other
# sign and an exponent that is lower by `down`, for float32_norm(): the
# exponent field of the one, whose mantissa is the least, the mantissa of
# the others without its highest bit, `down` and the length.
MIXED = ([(127, small, down, length)
          for length in (2, 64, 4096, 65536)
          for down in (0, 1, 4, 7, 8, 9, 12, 22, 23, 24, 25, 40)
          for small in (0x7FFFFF, 0x000000, 0x35A7C3)] +
         [(254, 0x7FFFFF, 0, 65536), (254, 0x7FFFFF, 23, 65536), (60, 0x000001, 23, 65536),
          (41, 0x7FFFFF, 40, 3), (24, 0x7FFFFF, 23, 65536), (1, 0x000000, 0, 65536)])

# Vectors that are drawn and then have one float for their first, for
# float32_norm(): the number of the floats, the length, the one, and the
# two parameters of the exponents. The others lie so far below the one
# that their squares count for a few units of the sum each, or for none.
AMONG = [
    (81, 65536, ONE_FLOAT, 104, 1),
    (82, 65536, ONE_FLOAT, 97, 4),
    (83, 4096, ONE_FLOAT, 103, 2),
    (84, 65536, 0x3FB504F3, 104, 1),
    (85, 65536, 0x7F7FFFFF, 229, 4),
    (86, 65536, 0x3FB504F3, 97, 4),
    (88, 65536, 0x3FFFFFFF, 90, 8),
]

# The angles and the numbers that the parts of float32.c are swept over.
SWEPT = 65536


def swept_angles():
    out = bytearray()
    for i in range(SWEPT):
        (c_sign, c), (s_sign, s) = sine_cosine_of(0x9E3779B97F4A7C15 * i % (1 << 64))
        out += c.to_bytes(8, "little") + s.to_bytes(8, "little") + bytes([c_sign + 2 * s_sign])
    return shake_256(bytes(out)).hexdigest(32)


def swept_powers():
    out = bytearray()
    for i in range(SWEPT):
        below = (0xC2B2AE3D27D4EB4F * i % (1 << 32)) >> i % 12
        out += exponential(below).to_bytes(8, "little")
    return shake_256(bytes(out)).hexdigest(32)


# Rows of one score and others that are all the same, for
# float32_softmax(): the two scores, as numbers, the length and the power
# of two.
TWO = ([(at, at - below, length, 0)
        for length in (2, 65, 4096, 65536)
        for below in (0, power(-26), Fraction(1, 370), Fraction(1, 3), 1, 3,
                      Fraction(1109, 200), Fraction(1109, 100), 20, Fraction(2218, 100),
                      Fraction(2219, 100), 23, 63, 64, 65)
        for at in (0, 5)] +
       [(1 << 40, 1 << 36, 2, 0), (-(1 << 50), (1 << 36) - 4096, 2, 0),
        (-(1 << 50), (1 << 36) - 4096, 2, -1), (1 << 20, (1 << 20) - 1, 3, 16),
        (power(-60), -power(-60), 3, 64), (3, 2, 1000, -64)])

PHASES = ([i << 61 for i in range(8)] + [(i << 61) - 1 & (1 << 64) - 1 for i in range(8)] +
          [(i << 61) + (1 << 32) for i in range(8)] +
          [0x9E3779B97F4A7C15 * i % (1 << 64) for i in range(1, 25)])
# The last five are of the few numbers at which the lowest of the 32 bits
# below the index makes a difference: about one number in 150000.
BELOWS = ([0, 1, 2, 3, 1 << 17, (1 << 17) - 1, (1 << 26) - 1, 1 << 26, (1 << 26) + 1,
           (1 << 32) - 1, 1 << 32, (1 << 32) + 1, 1 << 63, 33 << 26, (33 << 26) - 1] +
          [0x9E3779B97F4A7C15 * i % (1 << 32) for i in range(1, 26)] +
          [0x06B9C78B, 0x06B9C94D, 0x14E21790, 0x2419585A, 0x3570592A])


def rows_of(floats, length):
    return [floats[at:at + length] for at in range(0, len(floats), length)]


def table(out, kind, name, numbers, width, per_line):
    out.append(f"static const {kind} {name}[] = {{")
    for i in range(0, len(numbers), per_line):
        out.append("    " + " ".join(f"0x{x:0{width}x}," for x in numbers[i:i + per_line]))
    out.append("};\n")


def main():
    check_constants()
    check_turn()
    check_exponential()
    check_rows()
    out = ["""// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

// Known answers for tests.c and parts.c, written by vectors.py from a model
// that follows the words of float32.h in whole numbers of any size and
// exact fractions. Do not edit; run the script again.

#ifndef TEST_FLOAT32_VECTORS_H
#define TEST_FLOAT32_VECTORS_H

#include <stddef.h>
#include <stdint.h>

// The numbers of the tables of float32.c, each worked out from what it
// stands for: the parts of a turn by which the 32 pairs of a head turn from
// one place to the next, the terms of the sine and of the cosine, the
// powers 2^-(i/256), the logarithm of e to the base two and the natural
// logarithm of two.
"""]
    table(out, "uint64_t", "float32_model_turns", TURNS, 16, 4)
    table(out, "uint32_t", "float32_model_sine", SINE, 8, 6)
    table(out, "uint32_t", "float32_model_cosine", COSINE, 8, 5)
    table(out, "uint32_t", "float32_model_powers", POWERS, 8, 8)
    out.append(f"static const uint64_t float32_model_log2_e = 0x{LOG2_E:08x};")
    out.append(f"static const uint64_t float32_model_ln_2 = 0x{LN_2:08x};\n")

    out.append("""// The cosine and the sine of angles that are given as parts of a turn in
// units of 2^-64: magnitudes in units of 2^-32, and whether each is below
// zero.
struct float32_model_angle {
    uint64_t phase;
    uint64_t cosine;
    uint64_t sine;
    bool cosine_negative;
    bool sine_negative;
};

static const struct float32_model_angle float32_model_angles[] = {""")
    for phase in PHASES:
        (c_sign, c), (s_sign, s) = sine_cosine_of(phase)
        out.append(f"    {{0x{phase:016x}, 0x{c:09x}, 0x{s:09x}, {str(bool(c_sign)).lower()}, "
                   f"{str(bool(s_sign)).lower()}}},")
    out.append("};\n")

    out.append("""// e to the power of minus a number that is given in units of 2^-26, in
// units of 2^-32.
struct float32_model_power {
    uint64_t below;
    uint64_t power;
};

static const struct float32_model_power float32_model_powers_of[] = {""")
    for below in BELOWS:
        out.append(f"    {{0x{below:016x}, 0x{exponential(below):09x}}},")
    out.append("};\n")

    out.append(f"""// The cosines and sines of the {SWEPT} angles 0x9e3779b97f4a7c15 * i modulo
// 2^64, for i from 0: the SHAKE256 of 32 bytes of the two magnitudes as
// eight bytes each, the lowest first, and a byte that is 1 for a cosine
// below zero plus 2 for a sine below zero.
static const char float32_model_swept_angles[] =
    "{swept_angles()}";

// The powers of the {SWEPT} numbers that are the lowest 32 bits of
// 0xc2b2ae3d27d4eb4f * i, shifted down by i % 12 bits: hashed as eight
// bytes each.
static const char float32_model_swept_powers[] =
    "{swept_powers()}";
""")

    out.append("""// Pairs of floats, by their bits, and their sum: about zeros, floats that
// count as zero, floats that are not finite, sums beyond the largest float
// and below the smallest, and sums on the middle between two floats.
struct float32_summed {
    uint32_t a;
    uint32_t b;
    uint32_t sum;
};

static const struct float32_summed float32_summed[] = {""")
    for a, b in SUMMED:
        out.append(f"    {{0x{a:08x}, 0x{b:08x}, 0x{add(a, b):08x}}},")
    out.append("};\n")

    out.append("""// Floats and their squares, of the same kinds.
struct float32_squared {
    uint32_t value;
    uint32_t square;
};

static const struct float32_squared float32_squared[] = {""")
    for a in SQUARED:
        out.append(f"    {{0x{a:08x}, 0x{square(a):08x}}},")
    out.append("};\n")

    out.append(f"""// Sums of floats whose exponents are apart by every number from 0 to
// {APART - 1}. The fields of the lower exponents are {BASES[0]}, {BASES[1]} and {BASES[2]}, the
// mantissas without their highest bit are 0x000000, 0x7fffff, 0x000001,
// 0x400000, 0x7ffffe and 0x2aaaaa, and the signs are all four pairs: in
// that order of the loops, with the sign of the float of the higher
// exponent in the lowest bit of the pair, the sums a + b and b + a of each,
// as four bytes each, the lowest first. This is their SHAKE256 of 32 bytes.
static const char float32_swept_sums[] =
    "{digest(swept_sums())}";

// The squares of the floats of every exponent field from 1 to 254 with
// each of these mantissas, above zero and below it, hashed likewise.
static const char float32_swept_squares[] =
    "{digest(swept_squares())}";

// Floats that the test draws from SHAKE256 over "FlowCoin float32 test
// floats" and the byte `number`: five bytes for each float. The first four
// are a word r, the lowest byte first, which gives the sign, the mantissa
// and the exponent field low + (r >> 23 & 255) % span; the float is a zero
// of its sign where the fifth byte is below `zeros`. All digests below are
// the SHAKE256 of 32 bytes of floats as four bytes each, the lowest first.
//
// Twice `count` floats: the sums of the first half with the second, and the
// squares of the first half.
struct float32_drawn {{
    uint8_t number;
    size_t count;
    unsigned low;
    unsigned span;
    unsigned zeros;
    const char *sums;
    const char *squares;
}};

static const struct float32_drawn float32_drawn[] = {{""")
    for number, count, low, span, zeros in DRAWN:
        floats = drawn_floats(number, 2 * count, low, span, zeros)
        sums = [add(a, b) for a, b in zip(floats[:count], floats[count:])]
        squares = [square(a) for a in floats[:count]]
        out.append(f"    {{{number}, {count}, {low}, {span}, {zeros},")
        out.append(f'     "{digest(sums)}",')
        out.append(f'     "{digest(squares)}"}},')
    out.append("};\n")

    out.append("""// Vectors for float32_norm(): what they become, and their scales.
struct float32_normed {
    uint8_t number;
    size_t rows;
    size_t length;
    unsigned low;
    unsigned span;
    unsigned zeros;
    const char *normed;
    const char *scales;
};

static const struct float32_normed float32_normed[] = {""")
    for number, rows, length, low, span, zeros in NORMED:
        normed, scales = [], []
        for row in rows_of(drawn_floats(number, rows * length, low, span, zeros), length):
            one, scale = norm(row)
            check_norm(row, one, scale)
            normed += one
            scales.append(scale)
        out.append(f"    {{{number}, {rows}, {length}, {low}, {span}, {zeros},")
        out.append(f'     "{digest(normed)}",')
        out.append(f'     "{digest(scales)}"}},')
    out.append("};\n")

    out.append("""// Vectors for float32_turn(), with the place of the first, the period of
// the places and whether the turn goes back.
struct float32_turned {
    uint8_t number;
    size_t rows;
    size_t length;
    uint64_t first;
    size_t period;
    bool back;
    unsigned low;
    unsigned span;
    unsigned zeros;
    const char *turned;
};

static const struct float32_turned float32_turned[] = {""")
    for number, rows, length, first, period, back, low, span, zeros in TURNED:
        turned = []
        floats = rows_of(drawn_floats(number, rows * length, low, span, zeros), length)
        for r, row in enumerate(floats):
            place = (first + r % period) % (1 << 64)
            one = turn(row, place, back)
            check_turned(row, place, back, one)
            turned += one
        out.append(f"    {{{number}, {rows}, {length}, UINT64_C({first}), {period}, "
                   f"{str(bool(back)).lower()}, {low}, {span}, {zeros},")
        out.append(f'     "{digest(turned)}"}},')
    out.append("};\n")

    out.append("""// Scores for float32_softmax(), with the power of two that they are taken
// times and whether a row has its first scores alone.
struct float32_shared {
    uint8_t number;
    size_t rows;
    size_t length;
    int power;
    bool causal;
    unsigned low;
    unsigned span;
    unsigned zeros;
    const char *shares;
};

static const struct float32_shared float32_shared[] = {""")
    for number, rows, length, shift, causal, low, span, zeros in SHARED:
        shares = []
        floats = rows_of(drawn_floats(number, rows * length, low, span, zeros), length)
        for r, row in enumerate(floats):
            taken = r % length + 1 if causal else length
            one = softmax(row, shift, taken)
            check_softmax(row, shift, taken, one)
            shares += one
        out.append(f"    {{{number}, {rows}, {length}, {shift}, {str(bool(causal)).lower()}, "
                   f"{low}, {span}, {zeros},")
        out.append(f'     "{digest(shares)}"}},')
    out.append("};\n")

    out.append("""// Vectors of `length` floats that are all `value`, for float32_norm():
// what each of them becomes, and the scale.
struct float32_same {
    uint32_t value;
    size_t length;
    uint32_t normed;
    uint32_t scale;
};

static const struct float32_same float32_same[] = {""")
    for bits, length in SAME:
        row = [bits] * length
        normed, scale = norm(row)
        check_norm(row, normed, scale)
        assert normed == normed[:1] * length
        out.append(f"    {{0x{bits:08x}, {length}, 0x{normed[0]:08x}, 0x{scale:08x}}},")
    out.append("};\n")

    out.append("""// Vectors of `length` floats that are drawn like the others, without
// zeros, and then have `one` for their first float: what float32_norm()
// makes of them, and the scale.
struct float32_among {
    uint8_t number;
    size_t length;
    uint32_t one;
    unsigned low;
    unsigned span;
    const char *normed;
    uint32_t scale;
};

static const struct float32_among float32_among[] = {""")
    for number, length, one, low, span in AMONG:
        row = [one] + drawn_floats(number, length, low, span, 0)[1:]
        normed, scale = norm(row)
        check_norm(row, normed, scale)
        out.append(f"    {{{number}, {length}, 0x{one:08x}, {low}, {span},")
        out.append(f'     "{digest(normed)}", 0x{scale:08x}}},')
    out.append("};\n")

    out.append("""// Vectors of `length` floats for float32_norm(), the first of them `one`
// and every other `others`: what the two become, and the scale.
struct float32_mixed {
    uint32_t one;
    uint32_t others;
    size_t length;
    uint32_t normed;
    uint32_t normed_others;
    uint32_t scale;
};

static const struct float32_mixed float32_mixed[] = {""")
    for top, small, down, length in MIXED:
        row = [top << 23] + [(top - down) << 23 | small | 1 << 31] * (length - 1)
        normed, scale = norm(row)
        check_norm(row, normed, scale)
        assert normed[1:] == normed[1:2] * (length - 1)
        out.append(f"    {{0x{row[0]:08x}, 0x{row[1]:08x}, {length}, 0x{normed[0]:08x}, "
                   f"0x{normed[1]:08x}, 0x{scale:08x}}},")
    out.append("};\n")

    out.append("""// Rows of `length` scores for float32_softmax(), the first of them `one`
// and every other `others`: their shares.
struct float32_two {
    uint32_t one;
    uint32_t others;
    size_t length;
    int power;
    uint32_t share;
    uint32_t shares;
};

static const struct float32_two float32_two[] = {""")
    for one, others, length, shift in TWO:
        row = [float_of(one)] + [float_of(others)] * (length - 1)
        shares = softmax(row, shift, length)
        check_softmax(row, shift, length, shares)
        assert shares[1:] == shares[1:2] * (length - 1)
        out.append(f"    {{0x{row[0]:08x}, 0x{row[1]:08x}, {length}, {shift}, 0x{shares[0]:08x}, "
                   f"0x{shares[1]:08x}}},")
    out.append("};\n")
    out.append("#endif")
    print("\n".join(out))


if __name__ == "__main__":
    main()
