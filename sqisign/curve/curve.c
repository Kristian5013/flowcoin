// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "sqisign/curve/curve.h"

#include <assert.h>

enum : size_t {
    // p + 1 is this number times 2^CURVE_TORSION, and the number has this
    // many bits.
    CURVE_COFACTOR = 17,
    CURVE_COFACTOR_BITS = 5,
    // The number that the x of a point is looked for from where a hint
    // names none: the hints go up to 127.
    CURVE_HINT_END = 128,
    // The most points that a chain of isogenies keeps at a time, which
    // the longest chain does.
    CURVE_KEPT = 10,
};

// The x of the two points of order 2^664 that are the basis of the curve
// with A = 0, on which the way to a basis of any other curve fails
// (section 4.7 of the specification), in the limbs of the field.
static const struct fp2 curve_first_p = {
    {{
        UINT64_C(0x9ee7b1cddd3559f0), UINT64_C(0xc12d626b16e7f831), UINT64_C(0x6e8a9c37304471ac),
        UINT64_C(0x3a91511d582f6788), UINT64_C(0x2af77787c35d2ebe), UINT64_C(0x0d2a2d68eddeb735),
        UINT64_C(0xb8cdde3aa33c88e0), UINT64_C(0x6a413264423297e7), UINT64_C(0xf2929004b9a981a9),
        UINT64_C(0x3a8a8b56e560ae9c), UINT64_C(0x0000000010612794),
    }},
    {{
        UINT64_C(0x9674481708b16d15), UINT64_C(0x7de13a9378bd9a1a), UINT64_C(0xf4f9dbb17ec86c32),
        UINT64_C(0xbfb000d851c583ab), UINT64_C(0xc1b3af1fb0f09461), UINT64_C(0xd380edebc28eda15),
        UINT64_C(0xe094ccedcd2b2497), UINT64_C(0xcbb4874482e31a51), UINT64_C(0x2c37af3de3fb6672),
        UINT64_C(0x16ffcbfc980ad048), UINT64_C(0x000000000597a4ed),
    }},
};
static const struct fp2 curve_first_q = {
    {{
        UINT64_C(0xf9f502a4264444c7), UINT64_C(0x9de2b170711d43ae), UINT64_C(0xdd0743dadf5fadff),
        UINT64_C(0xa0cd4480412a9bb4), UINT64_C(0x2a362b94c8508596), UINT64_C(0x4b1904c2df414af3),
        UINT64_C(0x0fe3982b7659ec94), UINT64_C(0x2cbf157bf4c645b9), UINT64_C(0x9e29887df0952b37),
        UINT64_C(0x86c29bc4a96070e3), UINT64_C(0x0000000003532a6a),
    }},
    {{
        UINT64_C(0x66bf5a7add5ed882), UINT64_C(0xe45221e4b95cf21f), UINT64_C(0x5d8cfe2aabb831d0),
        UINT64_C(0xd3071a7beb935b78), UINT64_C(0xafa5d3597c154ce8), UINT64_C(0xfa623421e7ced432),
        UINT64_C(0xa495fdb6e1c5c261), UINT64_C(0x02aa681bbc2376c2), UINT64_C(0x9c5214fb65e0f597),
        UINT64_C(0xa985d1b959b9834a), UINT64_C(0x000000000525e053),
    }},
};

// Fills a curve from its coefficient, whatever that is.
static void curve_fill(struct curve *curve, const struct fp2 *a)
{
    struct fp2 two;

    fp2_set(&two, 2);
    curve->a = *a;
    fp2_add(&curve->a24, a, &two);
    fp2_half(&curve->a24, &curve->a24);
    fp2_half(&curve->a24, &curve->a24);
}

bool curve_set(struct curve *curve, const struct fp2 *a)
{
    struct fp2 two;
    struct fp2 minus;

    fp2_set(&two, 2);
    fp2_neg(&minus, &two);
    if (fp2_equal(a, &two) || fp2_equal(a, &minus)) {
        return false;
    }
    curve_fill(curve, a);
    return true;
}

// 2P on a curve whose (A + 2) / 4 is the quotient of two numbers, which
// the curves on the way of an isogeny are given with (algorithm 4.84).
static void curve_double_over(struct curve_point *twice, const struct curve_point *p,
                              const struct fp2 *a24, const struct fp2 *c24)
{
    struct fp2 sum;
    struct fp2 difference;
    struct fp2 cross;

    fp2_add(&sum, &p->x, &p->z);
    fp2_sqr(&sum, &sum);
    fp2_sub(&difference, &p->x, &p->z);
    fp2_sqr(&difference, &difference);
    fp2_sub(&cross, &sum, &difference);
    fp2_mul(&difference, &difference, c24);
    fp2_mul(&twice->x, &sum, &difference);
    fp2_mul(&sum, &cross, a24);
    fp2_add(&sum, &sum, &difference);
    fp2_mul(&twice->z, &sum, &cross);
}

void curve_double(struct curve_point *twice, const struct curve_point *p,
                  const struct curve *curve)
{
    struct fp2 sum;
    struct fp2 difference;
    struct fp2 cross;

    fp2_add(&sum, &p->x, &p->z);
    fp2_sqr(&sum, &sum);
    fp2_sub(&difference, &p->x, &p->z);
    fp2_sqr(&difference, &difference);
    fp2_sub(&cross, &sum, &difference);
    fp2_mul(&twice->x, &sum, &difference);
    fp2_mul(&sum, &cross, &curve->a24);
    fp2_add(&sum, &sum, &difference);
    fp2_mul(&twice->z, &sum, &cross);
}

void curve_add(struct curve_point *sum, const struct curve_point *p, const struct curve_point *q,
               const struct curve_point *pq)
{
    struct fp2 t0;
    struct fp2 t1;
    struct fp2 t2;
    struct fp2 t3;

    // Algorithm 4.85.
    fp2_add(&t0, &p->x, &p->z);
    fp2_sub(&t1, &p->x, &p->z);
    fp2_add(&t2, &q->x, &q->z);
    fp2_sub(&t3, &q->x, &q->z);
    fp2_mul(&t0, &t0, &t3);
    fp2_mul(&t1, &t1, &t2);
    fp2_add(&t2, &t0, &t1);
    fp2_sub(&t3, &t0, &t1);
    fp2_sqr(&t2, &t2);
    fp2_sqr(&t3, &t3);
    fp2_mul(&t2, &pq->z, &t2);
    fp2_mul(&sum->z, &pq->x, &t3);
    sum->x = t2;
}

void curve_double_add(struct curve_point *twice, struct curve_point *sum,
                      const struct curve_point *p, const struct curve_point *q,
                      const struct curve_point *pq, const struct curve *curve)
{
    struct curve_point doubled;
    struct curve_point added;
    struct fp2 t0;
    struct fp2 t1;
    struct fp2 t2;

    // Algorithm 4.86, into places of its own: a result may lie where an
    // operand does.
    fp2_add(&t0, &p->x, &p->z);
    fp2_sub(&t1, &p->x, &p->z);
    fp2_sqr(&doubled.x, &t0);
    fp2_sub(&t2, &q->x, &q->z);
    fp2_add(&added.x, &q->x, &q->z);
    fp2_mul(&t0, &t0, &t2);
    fp2_sqr(&doubled.z, &t1);
    fp2_mul(&t1, &t1, &added.x);
    fp2_sub(&t2, &doubled.x, &doubled.z);
    fp2_mul(&doubled.x, &doubled.x, &doubled.z);
    fp2_mul(&added.x, &curve->a24, &t2);
    fp2_sub(&added.z, &t0, &t1);
    fp2_add(&doubled.z, &doubled.z, &added.x);
    fp2_add(&added.x, &t0, &t1);
    fp2_mul(&doubled.z, &doubled.z, &t2);
    fp2_sqr(&added.z, &added.z);
    fp2_sqr(&added.x, &added.x);
    fp2_mul(&added.z, &added.z, &pq->x);
    fp2_mul(&added.x, &added.x, &pq->z);
    *twice = doubled;
    *sum = added;
}

// Whether a point has a coordinate of zero: the point at infinity, and
// the point with x = 0, with which the sums of points are not computed.
static bool curve_degenerate(const struct curve_point *p)
{
    return fp2_is_zero(&p->x) || fp2_is_zero(&p->z);
}

bool curve_equal(const struct curve_point *p, const struct curve_point *q)
{
    const bool p_far = fp2_is_zero(&p->z);
    const bool q_far = fp2_is_zero(&q->z);
    struct fp2 left;
    struct fp2 right;

    // Two points at infinity are one, and no other point is that one.
    fp2_mul(&left, &p->x, &q->z);
    fp2_mul(&right, &p->z, &q->x);
    return (p_far && q_far) || (!p_far && !q_far && fp2_equal(&left, &right));
}

bool curve_order_two(const struct curve_point *p, const struct curve *curve)
{
    struct fp2 sum;
    struct fp2 difference;
    struct fp2 cross;

    // x is zero, or x^2 + A x + 1 is: four times that is
    // 2 ((X + Z)^2 + (X - Z)^2) + A ((X + Z)^2 - (X - Z)^2).
    fp2_add(&sum, &p->x, &p->z);
    fp2_sqr(&sum, &sum);
    fp2_sub(&difference, &p->x, &p->z);
    fp2_sqr(&difference, &difference);
    fp2_sub(&cross, &sum, &difference);
    fp2_mul(&cross, &cross, &curve->a);
    fp2_add(&sum, &sum, &difference);
    fp2_add(&sum, &sum, &sum);
    fp2_add(&sum, &sum, &cross);
    return !fp2_is_zero(&p->z) && (fp2_is_zero(&p->x) || fp2_is_zero(&sum));
}

// Exchanges two points if `exchange` is true.
static void curve_swap(struct curve_point *p, struct curve_point *q, bool exchange)
{
    fp2_swap(&p->x, &q->x, exchange);
    fp2_swap(&p->z, &q->z, exchange);
}

// Bit `i` of a number in limbs.
static bool curve_bit(const uint64_t *n, size_t i)
{
    return (n[i / 64] >> i % 64 & 1) != 0;
}

void curve_multiply(struct curve_point *product, const uint64_t *n, size_t bits,
                    const struct curve_point *p, const struct curve *curve)
{
    const struct curve_point base = *p;
    struct curve_point low;
    struct curve_point high = base;
    bool exchanged = false;

    // Montgomery's ladder: the two points are [k]P and [k + 1]P for the
    // bits of n read so far, and the lower one starts at infinity. Each
    // turn doubles the one that the bit names and adds the two.
    fp2_set(&low.x, 1);
    fp2_set(&low.z, 0);
    for (size_t i = bits; i-- > 0;) {
        const bool bit = curve_bit(n, i);

        curve_swap(&low, &high, bit != exchanged);
        exchanged = bit;
        curve_double_add(&low, &high, &low, &high, &base, curve);
    }
    curve_swap(&low, &high, exchanged);
    *product = low;
}

bool curve_ladder(struct curve_point *sum, const uint64_t *n, size_t bits,
                  const struct curve_basis *basis, const struct curve *curve)
{
    struct curve_point doubling = basis->q;
    struct curve_point result = basis->p;
    struct curve_point other = basis->pq;

    if (curve_degenerate(&basis->pq)) {
        return false;
    }
    // Algorithm 4.88: Q is doubled at every turn, and added to the point
    // that the bit names, whose difference to it the third point is.
    for (size_t i = 0; i < bits; i++) {
        const bool clear = !curve_bit(n, i);

        curve_swap(&result, &other, clear);
        curve_double_add(&doubling, &result, &doubling, &result, &other, curve);
        curve_swap(&result, &other, clear);
    }
    *sum = result;
    return true;
}

// Of P and Q, one of the two points P + Q and P - Q: which is which is
// not known from the x alone, and the one that everyone takes alike is
// chosen by the root of algorithm 4.35 (algorithm 4.92). The
// coefficients of the quadratic that the two solve are multiplied by the
// conjugate of the last, which makes the choice the same for every X : Z
// of a point.
static void curve_difference(struct curve_point *chosen, const struct curve_point *p,
                             const struct curve_point *q, const struct curve *curve)
{
    struct fp2 bxx;
    struct fp2 bxz;
    struct fp2 bzz;
    struct fp2 t0;
    struct fp2 t1;

    fp2_mul(&t0, &p->x, &q->x);
    fp2_mul(&t1, &p->z, &q->z);
    fp2_sub(&bxx, &t0, &t1);
    fp2_sqr(&bxx, &bxx);
    fp2_add(&bxz, &t0, &t1);
    fp2_mul(&t0, &p->x, &q->z);
    fp2_mul(&t1, &p->z, &q->x);
    fp2_add(&bzz, &t0, &t1);
    fp2_mul(&bxz, &bxz, &bzz);
    fp2_sub(&bzz, &t0, &t1);
    fp2_sqr(&bzz, &bzz);
    fp2_mul(&t0, &t0, &t1);
    fp2_mul(&t0, &t0, &curve->a);
    fp2_add(&t0, &t0, &t0);
    fp2_add(&bxz, &bxz, &t0);

    fp2_conj(&t1, &bzz);
    fp2_mul(&bxx, &bxx, &t1);
    fp2_mul(&bxz, &bxz, &t1);
    fp2_mul(&bzz, &bzz, &t1);

    fp2_sqr(&t0, &bxz);
    fp2_mul(&t1, &bxx, &bzz);
    fp2_sub(&t0, &t0, &t1);
    fp2_sqrt(&t0, &t0);
    fp2_sub(&chosen->x, &bxz, &t0);
    chosen->z = bzz;
}

// Whether x is the x of a point of the curve: x^3 + A x^2 + x is a
// square.
static bool curve_holds(const struct fp2 *x, const struct curve *curve)
{
    struct fp2 value;
    struct fp2 one;

    fp2_set(&one, 1);
    fp2_add(&value, x, &curve->a);
    fp2_mul(&value, &value, x);
    fp2_add(&value, &value, &one);
    fp2_mul(&value, &value, x);
    return fp2_is_square(&value);
}

// Makes of a point one of order 2^order: times the odd part of p + 1,
// and doubled for every power of two that is left over.
static void curve_clear(struct curve_point *p, const struct curve *curve, size_t order)
{
    const uint64_t cofactor = CURVE_COFACTOR;

    curve_multiply(p, &cofactor, CURVE_COFACTOR_BITS, p, curve);
    for (size_t i = order; i < CURVE_TORSION; i++) {
        curve_double(p, p, curve);
    }
}

// The first point of a basis where A is no square: its x is n * A, for
// the n that is given, or for the first from CURVE_HINT_END on that
// gives a point where none is given. The second has x = -(x + A).
static void curve_basis_multiple(struct curve_point *p, struct curve_point *q,
                                 const struct curve *curve, uint64_t n)
{
    fp2_set(&p->z, 1);
    q->z = p->z;
    if (n != 0) {
        fp2_scale(&p->x, &curve->a, n);
    } else {
        fp2_scale(&p->x, &curve->a, CURVE_HINT_END);
        while (!curve_holds(&p->x, curve)) {
            fp2_add(&p->x, &p->x, &curve->a);
        }
    }
    fp2_add(&q->x, &curve->a, &p->x);
    fp2_neg(&q->x, &q->x);
}

// The first point of a basis where A is a square: its x is -A over
// 1 + ib, for the b that is given, or for the first from CURVE_HINT_END
// on with 1 + b^2 no square that gives a point where none is given. The
// second has x = -(x + A), over the same denominator.
static void curve_basis_quotient(struct curve_point *p, struct curve_point *q,
                                 const struct curve *curve, uint64_t b)
{
    struct fp2 value;
    struct fp2 square;
    struct fp number;

    fp2_set(&p->z, 1);
    if (b != 0) {
        fp_set(&p->z.im, b);
    } else {
        // -A / (1 + ib) is the x of a point if A^2 (z - 1) - z^2 is no
        // square, for z = 1 + ib.
        for (uint64_t n = CURVE_HINT_END;; n++) {
            fp_set(&number, n * n + 1);
            if (fp_is_square(&number)) {
                continue;
            }
            fp_set(&p->z.im, n);
            fp2_set(&value, 0);
            value.im = p->z.im;
            fp2_sqr(&square, &curve->a);
            fp2_mul(&value, &value, &square);
            fp2_sqr(&square, &p->z);
            fp2_sub(&value, &value, &square);
            if (!fp2_is_square(&value)) {
                break;
            }
        }
    }
    fp2_neg(&p->x, &curve->a);
    fp2_mul(&q->x, &curve->a, &p->z);
    fp2_add(&q->x, &q->x, &p->x);
    fp2_neg(&q->x, &q->x);
    q->z = p->z;
}

void curve_basis_from_hint(struct curve_basis *basis, const struct curve *curve, size_t order,
                           uint8_t hint)
{
    struct curve_point p;
    struct curve_point q;

    if (fp2_is_zero(&curve->a)) {
        // The fixed basis, doubled down to the order.
        p.x = curve_first_p;
        q.x = curve_first_q;
        fp2_set(&p.z, 1);
        q.z = p.z;
        for (size_t i = order; i < CURVE_TORSION; i++) {
            curve_double(&p, &p, curve);
            curve_double(&q, &q, curve);
        }
        basis->p = p;
        basis->q = q;
        curve_difference(&basis->pq, &p, &q, curve);
        return;
    }
    if ((hint & 1) == 0) {
        curve_basis_multiple(&p, &q, curve, hint >> 1);
    } else {
        curve_basis_quotient(&p, &q, curve, hint >> 1);
    }
    curve_clear(&p, curve, order);
    curve_clear(&q, curve, order);
    // The second point of the basis is the chosen difference of the two,
    // which lies over the point (0, 0), and the difference of the basis
    // is then the second of the two.
    basis->p = p;
    basis->pq = q;
    curve_difference(&basis->q, &p, &q, curve);
}

// Numbers of CURVE_SCALAR_LIMBS limbs, for curve_combine().
static bool curve_number_zero(const uint64_t *a)
{
    uint64_t any = 0;

    for (size_t i = 0; i < CURVE_SCALAR_LIMBS; i++) {
        any |= a[i];
    }
    return any == 0;
}

static bool curve_number_less(const uint64_t *a, const uint64_t *b)
{
    for (size_t i = CURVE_SCALAR_LIMBS; i-- > 0;) {
        if (a[i] < b[i]) {
            return true;
        }
        if (a[i] > b[i]) {
            return false;
        }
    }
    return false;
}

static void curve_number_sub(uint64_t *a, const uint64_t *b)
{
    uint64_t borrow = 0;

    for (size_t i = 0; i < CURVE_SCALAR_LIMBS; i++) {
        const uint64_t left = a[i] - b[i];
        // A limb borrows where it is the lesser, or equal and borrowed
        // from: never both.
        const uint64_t taken = (uint64_t)(a[i] < b[i]) + (left < borrow);

        a[i] = left - borrow;
        borrow = taken;
    }
}

static void curve_number_swap(uint64_t *a, uint64_t *b)
{
    for (size_t i = 0; i < CURVE_SCALAR_LIMBS; i++) {
        const uint64_t limb = a[i];

        a[i] = b[i];
        b[i] = limb;
    }
}

static void curve_number_half(uint64_t *a)
{
    for (size_t i = 0; i + 1 < CURVE_SCALAR_LIMBS; i++) {
        a[i] = (a[i] >> 1) + (a[i + 1] << 63);
    }
    a[CURVE_SCALAR_LIMBS - 1] >>= 1;
}

bool curve_combine(struct curve_point *sum, const uint64_t m[static CURVE_SCALAR_LIMBS],
                   const uint64_t n[static CURVE_SCALAR_LIMBS], size_t bits,
                   const struct curve_basis *basis, const struct curve *curve)
{
    uint64_t s0[CURVE_SCALAR_LIMBS];
    uint64_t s1[CURVE_SCALAR_LIMBS];
    uint64_t four[CURVE_SCALAR_LIMBS];
    struct curve_point x0 = basis->p;
    struct curve_point x1 = basis->q;
    struct curve_point difference = basis->pq;
    struct curve_point kept;

    assert(bits + 2 <= 64 * CURVE_SCALAR_LIMBS);
    if (curve_degenerate(&basis->p) || curve_degenerate(&basis->q) ||
        curve_degenerate(&basis->pq)) {
        return false;
    }
    for (size_t i = 0; i < CURVE_SCALAR_LIMBS; i++) {
        const size_t low = 64 * i;
        const uint64_t mask = low + 64 <= bits ? UINT64_MAX
                              : low >= bits ? 0 : (UINT64_C(1) << (bits - low)) - 1;

        s0[i] = m[i] & mask;
        s1[i] = n[i] & mask;
    }
    if (curve_number_zero(s0) && curve_number_zero(s1)) {
        return false;
    }

    // A chain of differential additions by the two numbers, as Euclid's
    // algorithm goes through them: x0 and x1 are the points that s0 and
    // s1 count, the sum looked for is [s0]x0 + [s1]x1 at every turn, and
    // the third point is the difference of the two.
    while (!curve_number_zero(s0)) {
        if (curve_number_less(s1, s0)) {
            curve_number_swap(s0, s1);
            kept = x0;
            x0 = x1;
            x1 = kept;
        }
        // Four times the lesser number.
        four[0] = s0[0] << 2;
        for (size_t i = 1; i < CURVE_SCALAR_LIMBS; i++) {
            four[i] = (s0[i] << 2) + (s0[i - 1] >> 62);
        }
        if (curve_number_less(s1, four)) {
            curve_number_sub(s1, s0);
            kept = x0;
            curve_add(&x0, &x1, &x0, &difference);
            difference = kept;
            if (curve_degenerate(&x0)) {
                return false;
            }
        } else if ((s1[0] & 1) == (s0[0] & 1)) {
            curve_number_sub(s1, s0);
            curve_number_half(s1);
            curve_add(&x0, &x1, &x0, &difference);
            curve_double(&x1, &x1, curve);
            if (curve_degenerate(&x0) || curve_degenerate(&x1)) {
                return false;
            }
        } else if ((s1[0] & 1) == 0) {
            curve_number_half(s1);
            curve_add(&difference, &x1, &difference, &x0);
            curve_double(&x1, &x1, curve);
            if (curve_degenerate(&difference) || curve_degenerate(&x1)) {
                return false;
            }
        } else {
            curve_number_half(s0);
            curve_add(&difference, &x0, &difference, &x1);
            curve_double(&x0, &x0, curve);
            if (curve_degenerate(&difference) || curve_degenerate(&x0)) {
                return false;
            }
        }
    }
    while ((s1[0] & 1) == 0) {
        curve_number_half(s1);
        curve_double(&x1, &x1, curve);
    }
    // What is left of the number is odd, and the point is multiplied by
    // it unless it is one: without its lowest bit, nothing.
    s1[0] -= 1;
    if (!curve_number_zero(s1)) {
        s1[0] += 1;
        curve_multiply(&x1, s1, bits, &x1, curve);
    }
    if (curve_degenerate(&x1)) {
        return false;
    }
    *sum = x1;
    return true;
}

// The largest of a list of elements in the order of fp2_less().
static void curve_largest(struct fp2 *largest, const struct fp2 *list, size_t count)
{
    *largest = list[0];
    for (size_t i = 1; i < count; i++) {
        fp2_select(largest, largest, &list[i], fp2_less(largest, &list[i]));
    }
}

// The coefficient that a pair a : b gives as the quotient of two
// numbers: 2 (a^4 + b^4) over a^4 - b^4.
static void curve_coefficient(struct fp2 *top, struct fp2 *bottom, const struct fp2 *a,
                              const struct fp2 *b)
{
    struct fp2 a4;
    struct fp2 b4;

    fp2_sqr(&a4, a);
    fp2_sqr(&a4, &a4);
    fp2_sqr(&b4, b);
    fp2_sqr(&b4, &b4);
    fp2_add(top, &a4, &b4);
    fp2_add(top, top, top);
    fp2_sub(bottom, &a4, &b4);
}

bool curve_from_theta(struct curve *curve, const struct fp2 *a, const struct fp2 *b)
{
    struct fp2 tops[3];
    struct fp2 bottoms[3];
    struct fp2 list[6];
    struct fp2 first;
    struct fp2 second;
    struct fp2 largest;

    // The pair itself, the pair of its sum and difference, and the pair
    // -ia + b : a - ib; each with the coefficient and minus it.
    curve_coefficient(&tops[0], &bottoms[0], a, b);
    fp2_add(&first, a, b);
    fp2_sub(&second, a, b);
    curve_coefficient(&tops[1], &bottoms[1], &first, &second);
    fp2_times_i(&first, a, false);
    fp2_add(&first, &first, b);
    fp2_times_i(&second, b, false);
    fp2_add(&second, a, &second);
    curve_coefficient(&tops[2], &bottoms[2], &first, &second);
    fp2_inv_many(bottoms, 3);
    if (fp2_is_zero(&bottoms[0])) {
        return false;
    }
    for (size_t i = 0; i < 3; i++) {
        fp2_mul(&list[i], &tops[i], &bottoms[i]);
        fp2_neg(&list[i + 3], &list[i]);
    }
    curve_largest(&largest, list, 6);
    curve_fill(curve, &largest);
    return true;
}

bool curve_isogeny(struct curve *codomain, const struct curve_point *kernel,
                   const struct curve *curve, size_t length)
{
    struct curve_point kept[CURVE_KEPT];
    size_t left[CURVE_KEPT];
    struct fp2 a24 = curve->a24;
    struct fp2 c24;
    size_t top = 0;

    assert(length >= 4 && length % 2 == 0 && length <= CURVE_TORSION);
    fp2_set(&c24, 1);
    kept[0] = *kernel;
    left[0] = length;
    // An isogeny of degree four at a time. Its kernel is a point of
    // order four, which the point that is kept at the top becomes by
    // doublings; the points on the way down are kept, half way each
    // time, and carried through the isogeny, so that no point is doubled
    // from the start again (algorithm 4.99).
    for (size_t step = 0; step + 1 < length / 2; step++) {
        struct fp2 x2;
        struct fp2 z2;
        struct fp2 sum;
        struct fp2 difference;
        struct fp2 scale;

        while (left[top] != 2) {
            const size_t doublings = left[top] / 4 * 2;

            kept[top + 1] = kept[top];
            for (size_t i = 0; i < doublings; i++) {
                curve_double_over(&kept[top + 1], &kept[top + 1], &a24, &c24);
            }
            left[top + 1] = left[top] - doublings;
            top++;
        }
        if (step == 0) {
            // The first kernel point shows whether the point that was
            // given has its order: twice it has order two, and is not
            // the point (0, 0), which the formulas do not take.
            struct curve_point twice;

            curve_double(&twice, &kept[top], curve);
            if (!curve_order_two(&twice, curve) || fp2_is_zero(&twice.x)) {
                return false;
            }
        }
        // The curve after the isogeny (algorithm 4.97) and the numbers
        // that carry a point through it (algorithm 4.98).
        fp2_sqr(&x2, &kept[top].x);
        fp2_sqr(&z2, &kept[top].z);
        fp2_add(&sum, &z2, &x2);
        fp2_sub(&difference, &z2, &x2);
        fp2_mul(&a24, &sum, &difference);
        fp2_sqr(&c24, &z2);
        fp2_add(&sum, &kept[top].x, &kept[top].z);
        fp2_sub(&difference, &kept[top].x, &kept[top].z);
        fp2_add(&scale, &z2, &z2);
        fp2_add(&scale, &scale, &scale);
        for (size_t i = 0; i < top; i++) {
            struct fp2 t0;
            struct fp2 t1;

            fp2_add(&t0, &kept[i].x, &kept[i].z);
            fp2_sub(&t1, &kept[i].x, &kept[i].z);
            fp2_mul(&kept[i].x, &t0, &difference);
            fp2_mul(&kept[i].z, &t1, &sum);
            fp2_mul(&t0, &t0, &t1);
            fp2_mul(&t0, &t0, &scale);
            fp2_add(&t1, &kept[i].x, &kept[i].z);
            fp2_sub(&kept[i].z, &kept[i].x, &kept[i].z);
            fp2_sqr(&t1, &t1);
            fp2_sqr(&kept[i].z, &kept[i].z);
            fp2_add(&kept[i].x, &t0, &t1);
            fp2_sub(&t0, &t0, &kept[i].z);
            fp2_mul(&kept[i].x, &kept[i].x, &t1);
            fp2_mul(&kept[i].z, &kept[i].z, &t0);
            left[i] -= 2;
        }
        top--;
    }
    // What is left of the point has order four on the last curve, and
    // names it.
    return curve_from_theta(codomain, &kept[0].x, &kept[0].z);
}
