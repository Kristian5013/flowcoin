// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "sqisign/curve/curve.h"

#include "base/bytes.h"
#include "crypto/keccak.h"
#include "test/check.h"
#include "test/sqisign_curve/vectors.h"
#include "test/suites.h"

#include <stdio.h>
#include <string.h>

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

enum : size_t {
    VECTORS = COUNT(curve_vectors),
    // The orders of the two kinds of basis, and the bits of the numbers
    // that the answers multiply by.
    NARROW = 258,
    WIDE = 402,
    CHALLENGE = 256,
    MULTIPLE = 200,
};

enum { UNWRITTEN = 0x5c };

static struct fp2 element(const char *hex)
{
    uint8_t bytes[FP2_BYTES];
    struct fp2 a;

    memset(&a, UNWRITTEN, sizeof a);
    CHECK(unhex(bytes, sizeof bytes, hex) == sizeof bytes);
    CHECK(fp2_decode(&a, bytes));
    return a;
}

// The curve of a vector.
static struct curve curve_of(size_t v)
{
    const struct fp2 a = element(curve_vectors[v].a);
    struct curve curve;

    CHECK(curve_set(&curve, &a));
    return curve;
}

// A number of so many bytes, lowest first, as limbs.
static void number(uint64_t limbs[static CURVE_SCALAR_LIMBS], const char *hex)
{
    uint8_t bytes[8 * CURVE_SCALAR_LIMBS] = {0};

    CHECK(unhex(bytes, sizeof bytes, hex) == strlen(hex) / 2);
    for (size_t i = 0; i < CURVE_SCALAR_LIMBS; i++) {
        limbs[i] = load64_le(bytes + 8 * i);
    }
}

// Checks that a point is the one with the x that hex gives, or the point
// at infinity for an empty string.
static void point_is(const struct curve_point *p, const char *hex, const char *what, int line)
{
    uint8_t expected[FP2_BYTES];
    uint8_t bytes[FP2_BYTES];
    struct fp2 x;

    if (hex[0] == '\0') {
        check_true(fp2_is_zero(&p->z), what, __FILE__, line);
        return;
    }
    check_true(!fp2_is_zero(&p->z), what, __FILE__, line);
    CHECK(unhex(expected, sizeof expected, hex) == sizeof expected);
    fp2_inv(&x, &p->z);
    fp2_mul(&x, &x, &p->x);
    fp2_encode(bytes, &x);
    check_bytes(bytes, expected, sizeof expected, what, __FILE__, line);
}

#define POINT_IS(p, hex) point_is(p, hex, #p " is " #hex, __LINE__)

// A point doubled so many times.
static struct curve_point doubled(struct curve_point p, const struct curve *curve, size_t times)
{
    for (size_t i = 0; i < times; i++) {
        curve_double(&p, &p, curve);
    }
    return p;
}

// A basis doubled so many times, which is one of a lower order.
static struct curve_basis lowered(struct curve_basis basis, const struct curve *curve,
                                  size_t times)
{
    basis.p = doubled(basis.p, curve, times);
    basis.q = doubled(basis.q, curve, times);
    basis.pq = doubled(basis.pq, curve, times);
    return basis;
}

// Whether [m]P + [n]Q of a basis of order 2^402 is reached and is the
// point that is expected.
static bool sum_is(const uint64_t m[static CURVE_SCALAR_LIMBS],
                   const uint64_t n[static CURVE_SCALAR_LIMBS], const struct curve_basis *basis,
                   const struct curve *curve, const struct curve_point *expected)
{
    struct curve_point point;

    memset(&point, UNWRITTEN, sizeof point);
    return curve_combine(&point, m, n, WIDE, basis, curve) && curve_equal(&point, expected);
}

// The answers of the model on a walk of curves.
static void test_vectors(void)
{
    for (size_t v = 0; v < VECTORS; v++) {
        const struct curve_vector *vector = &curve_vectors[v];
        const unsigned long failures = check_failures;
        const struct curve curve = curve_of(v);
        const struct fp2 next_a = element(vector->next);
        struct curve_basis basis;
        struct curve_basis wide;
        struct curve_point point;
        struct curve_point other;
        struct curve next;
        struct fp2 value;
        uint64_t n[CURVE_SCALAR_LIMBS];
        uint64_t m[CURVE_SCALAR_LIMBS];
        uint64_t s[CURVE_SCALAR_LIMBS];
        uint64_t t[CURVE_SCALAR_LIMBS];
        uint64_t one[CURVE_SCALAR_LIMBS] = {1};
        uint64_t zero[CURVE_SCALAR_LIMBS] = {0};

        // (A + 2) / 4, four times which is A + 2.
        fp2_add(&value, &curve.a24, &curve.a24);
        fp2_add(&value, &value, &value);
        fp2_set(&next.a, 2);
        fp2_add(&next.a, &next.a, &curve.a);
        CHECK(fp2_equal(&value, &next.a));

        memset(&basis, UNWRITTEN, sizeof basis);
        curve_basis_from_hint(&basis, &curve, NARROW, vector->hint);
        POINT_IS(&basis.p, vector->p);
        POINT_IS(&basis.q, vector->q);
        POINT_IS(&basis.pq, vector->pq);
        // Each point of the basis has order 2^258, and the second lies
        // over the point with x = 0.
        point = doubled(basis.p, &curve, NARROW - 1);
        CHECK(curve_order_two(&point, &curve) && !fp2_is_zero(&point.x));
        point = doubled(basis.q, &curve, NARROW - 1);
        CHECK(curve_order_two(&point, &curve) && fp2_is_zero(&point.x));
        point = doubled(basis.pq, &curve, NARROW - 1);
        CHECK(curve_order_two(&point, &curve) && !fp2_is_zero(&point.x));
        curve_double(&point, &point, &curve);
        CHECK(fp2_is_zero(&point.z) && !curve_order_two(&point, &curve));

        curve_double(&point, &basis.p, &curve);
        POINT_IS(&point, vector->twice);
        point = basis.p;
        curve_double(&point, &point, &curve);
        POINT_IS(&point, vector->twice);

        curve_add(&point, &basis.p, &basis.q, &basis.pq);
        POINT_IS(&point, vector->sum);
        // Over each operand.
        point = basis.p;
        curve_add(&point, &point, &basis.q, &basis.pq);
        POINT_IS(&point, vector->sum);
        point = basis.q;
        curve_add(&point, &basis.p, &point, &basis.pq);
        POINT_IS(&point, vector->sum);
        point = basis.pq;
        curve_add(&point, &basis.p, &basis.q, &point);
        POINT_IS(&point, vector->sum);

        curve_double_add(&point, &other, &basis.p, &basis.q, &basis.pq, &curve);
        POINT_IS(&point, vector->twice);
        POINT_IS(&other, vector->sum);
        point = basis.p;
        other = basis.q;
        curve_double_add(&point, &other, &point, &other, &basis.pq, &curve);
        POINT_IS(&point, vector->twice);
        POINT_IS(&other, vector->sum);

        number(n, vector->n);
        curve_multiply(&point, n, MULTIPLE, &basis.p, &curve);
        POINT_IS(&point, vector->multiple);
        point = basis.p;
        curve_multiply(&point, n, MULTIPLE, &point, &curve);
        POINT_IS(&point, vector->multiple);
        // The bits above those that are asked for are not looked at, and
        // the numbers 0, 1 and 2 give infinity, the point and twice it.
        n[MULTIPLE / 64] |= UINT64_C(1) << MULTIPLE % 64;
        curve_multiply(&point, n, MULTIPLE, &basis.p, &curve);
        POINT_IS(&point, vector->multiple);
        curve_multiply(&point, zero, MULTIPLE, &basis.p, &curve);
        CHECK(fp2_is_zero(&point.z));
        curve_multiply(&point, one, MULTIPLE, &basis.p, &curve);
        POINT_IS(&point, vector->p);
        one[0] = 2;
        curve_multiply(&point, one, 2, &basis.p, &curve);
        POINT_IS(&point, vector->twice);
        one[0] = 1;

        number(m, vector->m);
        memset(&point, UNWRITTEN, sizeof point);
        CHECK(curve_ladder(&point, m, CHALLENGE, &basis, &curve));
        POINT_IS(&point, vector->kernel);
        // The same point by the other way to a sum of multiples, and its
        // parts by that way.
        CHECK(curve_combine(&other, one, m, CHALLENGE, &basis, &curve));
        CHECK(curve_equal(&other, &point) && curve_equal(&point, &other));
        CHECK(curve_combine(&other, one, zero, CHALLENGE, &basis, &curve));
        POINT_IS(&other, vector->p);
        CHECK(curve_combine(&other, zero, one, CHALLENGE, &basis, &curve));
        POINT_IS(&other, vector->q);
        CHECK(curve_ladder(&other, zero, CHALLENGE, &basis, &curve));
        POINT_IS(&other, vector->p);
        CHECK(curve_ladder(&other, one, CHALLENGE, &basis, &curve));
        POINT_IS(&other, vector->sum);

        memset(&next, UNWRITTEN, sizeof next);
        CHECK(curve_isogeny(&next, &point, &curve, NARROW));
        CHECK(fp2_equal(&next.a, &next_a));
        fp2_add(&value, &next.a24, &next.a24);
        fp2_add(&value, &value, &value);
        fp2_set(&other.x, 2);
        fp2_add(&other.x, &other.x, &next.a);
        CHECK(fp2_equal(&value, &other.x));
        if (v + 1 < VECTORS) {
            CHECK(strcmp(vector->next, curve_vectors[v + 1].a) == 0);
        }

        memset(&wide, UNWRITTEN, sizeof wide);
        curve_basis_from_hint(&wide, &curve, WIDE, vector->hint);
        POINT_IS(&wide.p, vector->wide_p);
        POINT_IS(&wide.q, vector->wide_q);
        POINT_IS(&wide.pq, vector->wide_pq);
        // The first point of the wider basis doubled down is that of the
        // narrower one, and so is the third, or on the curve with A = 0
        // the second. The point that is left is one of the two whose x
        // the others leave open, chosen anew for every order: doubled
        // down it is that of the narrower basis or the other of the two.
        point = doubled(wide.p, &curve, WIDE - NARROW);
        POINT_IS(&point, vector->p);
        if (fp2_is_zero(&curve.a)) {
            point = doubled(wide.q, &curve, WIDE - NARROW);
            POINT_IS(&point, vector->q);
            point = doubled(wide.pq, &curve, WIDE - NARROW);
            curve_add(&other, &basis.p, &basis.q, &basis.pq);
            CHECK(curve_equal(&point, &basis.pq) != curve_equal(&point, &other));
        } else {
            point = doubled(wide.pq, &curve, WIDE - NARROW);
            POINT_IS(&point, vector->pq);
            point = doubled(wide.q, &curve, WIDE - NARROW);
            curve_add(&other, &basis.p, &basis.pq, &basis.q);
            CHECK(curve_equal(&point, &basis.q) != curve_equal(&point, &other));
        }

        number(s, vector->s);
        number(t, vector->t);
        memset(&point, UNWRITTEN, sizeof point);
        CHECK(curve_combine(&point, s, t, WIDE, &wide, &curve));
        POINT_IS(&point, vector->combined);
        // The bits above the order are not looked at.
        s[WIDE / 64] ^= UINT64_C(1) << WIDE % 64;
        t[CURVE_SCALAR_LIMBS - 1] ^= UINT64_C(1) << 63;
        CHECK(curve_combine(&point, s, t, WIDE, &wide, &curve));
        POINT_IS(&point, vector->combined);
        if (check_failures != failures) {
            printf("  on curve %zu\n", v);
        }
    }
    // The numbers of curve.h, written here once more.
    CHECK(CURVE_TORSION == 664 && CURVE_SCALAR_LIMBS == 7);
}

// Hints that are not those of their curve.
static void test_hints(void)
{
    for (size_t v = 0; v < COUNT(curve_hint_vectors); v++) {
        const struct curve_hint_vector *vector = &curve_hint_vectors[v];
        const struct curve curve = curve_of(vector->curve);
        struct curve_basis basis;
        struct curve_point kernel;
        struct curve next;
        struct curve before;
        uint64_t m[CURVE_SCALAR_LIMBS];
        bool works;

        curve_basis_from_hint(&basis, &curve, NARROW, vector->hint);
        POINT_IS(&basis.p, vector->p);
        POINT_IS(&basis.q, vector->q);
        POINT_IS(&basis.pq, vector->pq);
        number(m, curve_vectors[vector->curve].m);
        memset(&next, UNWRITTEN, sizeof next);
        before = next;
        works = curve_ladder(&kernel, m, CHALLENGE, &basis, &curve) &&
                curve_isogeny(&next, &kernel, &curve, NARROW);
        CHECK(works == vector->isogeny);
        CHECK(works || memcmp(&next, &before, sizeof next) == 0);
    }
}

// What is refused, and what two points being one means.
static void test_refused(void)
{
    const struct curve curve = curve_of(1);
    struct curve_basis basis;
    struct curve_basis broken;
    struct curve_point point;
    struct curve_point other;
    struct curve_point far;
    struct curve made;
    struct curve before;
    struct fp2 a;
    struct fp2 b;
    uint64_t m[CURVE_SCALAR_LIMBS];
    uint64_t even[CURVE_SCALAR_LIMBS];
    uint64_t odd[CURVE_SCALAR_LIMBS];
    uint64_t zero[CURVE_SCALAR_LIMBS] = {0};
    uint64_t high[CURVE_SCALAR_LIMBS] = {0};

    // The coefficients 2 and -2 are those of no curve, and zero is one.
    memset(&made, UNWRITTEN, sizeof made);
    before = made;
    fp2_set(&a, 2);
    CHECK(!curve_set(&made, &a));
    fp2_neg(&a, &a);
    CHECK(!curve_set(&made, &a));
    CHECK(memcmp(&made, &before, sizeof made) == 0);
    fp2_set(&a, 0);
    CHECK(curve_set(&made, &a) && fp2_is_zero(&made.a));
    fp2_set(&a, 3);
    CHECK(curve_set(&made, &a));

    curve_basis_from_hint(&basis, &curve, NARROW, curve_vectors[1].hint);
    number(m, curve_vectors[1].m);

    // A point is one with itself in other numbers, and with no other;
    // the point at infinity is one with itself alone.
    fp2_set(&a, 7);
    fp2_mul(&other.x, &basis.p.x, &a);
    fp2_mul(&other.z, &basis.p.z, &a);
    CHECK(curve_equal(&basis.p, &other) && curve_equal(&other, &basis.p));
    CHECK(!curve_equal(&basis.p, &basis.q) && !curve_equal(&basis.q, &basis.pq));
    fp2_set(&far.x, 1);
    fp2_set(&far.z, 0);
    point = far;
    fp2_set(&point.x, 5);
    CHECK(curve_equal(&far, &point) && !curve_equal(&far, &basis.p));
    CHECK(!curve_equal(&basis.p, &far));
    // A point with x = 0 and one with another x are two, though the
    // products across them are equal where one has Z = 0.
    fp2_set(&point.x, 0);
    fp2_set(&point.z, 1);
    CHECK(!curve_equal(&point, &far) && !curve_equal(&far, &point));
    CHECK(curve_order_two(&point, &curve) && !curve_order_two(&far, &curve));
    CHECK(!curve_order_two(&basis.p, &curve));

    // A ladder takes no basis whose difference has a coordinate of zero,
    // and writes nothing then.
    memset(&point, UNWRITTEN, sizeof point);
    other = point;
    broken = basis;
    fp2_set(&broken.pq.x, 0);
    CHECK(!curve_ladder(&point, m, CHALLENGE, &broken, &curve));
    broken = basis;
    fp2_set(&broken.pq.z, 0);
    CHECK(!curve_ladder(&point, m, CHALLENGE, &broken, &curve));
    fp2_set(&broken.pq.x, 0);
    CHECK(!curve_ladder(&point, m, CHALLENGE, &broken, &curve));
    CHECK(memcmp(&point, &other, sizeof point) == 0);

    // A sum of multiples is refused for two zeros, for a point of the
    // basis with a coordinate of zero, and where the way to it comes to
    // such a point: twice the number of a point of order two.
    CHECK(!curve_combine(&point, zero, zero, CHALLENGE, &basis, &curve));
    high[CHALLENGE / 64] = UINT64_C(1) << CHALLENGE % 64;
    CHECK(!curve_combine(&point, high, high, CHALLENGE, &basis, &curve));
    CHECK(memcmp(&point, &other, sizeof point) == 0);
    memcpy(even, m, sizeof even);
    memcpy(odd, m, sizeof odd);
    even[0] &= ~UINT64_C(1);
    odd[0] |= 1;
    for (size_t which = 0; which < 6; which++) {
        struct curve_point *broke = which / 2 == 0 ? &broken.p : which / 2 == 1 ? &broken.q
                                                                                : &broken.pq;

        broken = basis;
        fp2_set(which % 2 == 0 ? &broke->x : &broke->z, 0);
        CHECK(!curve_combine(&point, m, m, CHALLENGE, &broken, &curve));
        // And with numbers on whose way the point is not looked at: a
        // multiple of the second point alone for the first, an even
        // multiple of the first for the second, and an odd one for the
        // difference.
        if (which / 2 == 0) {
            CHECK(curve_combine(&point, zero, m, CHALLENGE, &basis, &curve));
            CHECK(!curve_combine(&point, zero, m, CHALLENGE, &broken, &curve));
        } else if (which / 2 == 1) {
            CHECK(curve_combine(&point, even, zero, CHALLENGE, &basis, &curve));
            CHECK(!curve_combine(&point, even, zero, CHALLENGE, &broken, &curve));
        } else {
            CHECK(curve_combine(&point, odd, zero, CHALLENGE, &basis, &curve));
            CHECK(!curve_combine(&point, odd, zero, CHALLENGE, &broken, &curve));
        }
    }
    memset(high, 0, sizeof high);
    high[(NARROW - 1) / 64] = UINT64_C(1) << (NARROW - 1) % 64;
    CHECK(curve_combine(&point, high, zero, NARROW, &basis, &curve));
    CHECK(curve_order_two(&point, &curve));
    high[NARROW / 64] = UINT64_C(1) << NARROW % 64;
    high[(NARROW - 1) / 64] &= ~(UINT64_C(1) << (NARROW - 1) % 64);
    CHECK(!curve_combine(&point, high, zero, NARROW + 1, &basis, &curve));

    // An isogeny is computed from a point of the order that is said, and
    // from no other: not from twice the point, not from the point taken
    // for one of a higher order, and not from a point over (0, 0).
    CHECK(curve_ladder(&point, m, CHALLENGE, &basis, &curve));
    CHECK(curve_isogeny(&made, &point, &curve, NARROW));
    memset(&made, UNWRITTEN, sizeof made);
    before = made;
    curve_double(&other, &point, &curve);
    CHECK(!curve_isogeny(&made, &other, &curve, NARROW));
    memset(&made, UNWRITTEN, sizeof made);
    before = made;
    CHECK(!curve_isogeny(&made, &point, &curve, NARROW + 2));
    CHECK(!curve_isogeny(&made, &basis.q, &curve, NARROW));
    CHECK(!curve_isogeny(&made, &far, &curve, NARROW));
    CHECK(memcmp(&made, &before, sizeof made) == 0);
    // The shortest: a point of order sixteen gives an isogeny of degree
    // four.
    other = doubled(point, &curve, NARROW - 4);
    CHECK(curve_isogeny(&made, &other, &curve, 4));

    // A pair that gives no curve: with a^4 = b^4 in one of its three
    // forms.
    fp2_set(&a, 3);
    b = a;
    memset(&made, UNWRITTEN, sizeof made);
    before = made;
    CHECK(!curve_from_theta(&made, &a, &b));
    fp2_set(&b, 0);
    CHECK(!curve_from_theta(&made, &a, &b));
    CHECK(memcmp(&made, &before, sizeof made) == 0);
    // And one that does, the same from every multiple of the pair.
    fp2_set(&b, 5);
    CHECK(curve_from_theta(&made, &a, &b));
    fp2_set(&point.x, 11);
    fp2_mul(&a, &a, &point.x);
    fp2_mul(&b, &b, &point.x);
    CHECK(curve_from_theta(&before, &a, &b));
    CHECK(fp2_equal(&made.a, &before.a) && fp2_equal(&made.a24, &before.a24));
}

static void run_length(void *argument)
{
    const struct curve curve = curve_of(1);
    struct curve_basis basis;
    struct curve next;
    bool made;

    curve_basis_from_hint(&basis, &curve, NARROW, curve_vectors[1].hint);
    made = curve_isogeny(&next, &basis.p, &curve, *(const size_t *)argument);
    (void)made;
}

// The longest isogeny and the shortest, and the lengths that are none.
static void test_lengths(void)
{
    static const size_t wrong[] = {0, 2, 3, 5, CURVE_TORSION - 1, CURVE_TORSION + 1,
                                   CURVE_TORSION + 2};
    const struct curve curve = curve_of(0);
    const struct fp2 longest = element(curve_longest);
    const struct fp2 shortest = element(curve_shortest);
    struct curve_basis basis;
    struct curve_point point;
    struct curve next;
    size_t length;

    // The basis of the whole order: nothing is doubled, and the second
    // point lies over the point with x = 0.
    CHECK(fp2_is_zero(&curve.a));
    curve_basis_from_hint(&basis, &curve, CURVE_TORSION, 0);
    point = doubled(basis.p, &curve, CURVE_TORSION - 1);
    CHECK(curve_order_two(&point, &curve) && !fp2_is_zero(&point.x));
    point = doubled(basis.q, &curve, CURVE_TORSION - 1);
    CHECK(curve_order_two(&point, &curve) && fp2_is_zero(&point.x));

    memset(&next, UNWRITTEN, sizeof next);
    CHECK(curve_isogeny(&next, &basis.p, &curve, CURVE_TORSION));
    CHECK(fp2_equal(&next.a, &longest));
    point = doubled(basis.p, &curve, CURVE_TORSION - 4);
    memset(&next, UNWRITTEN, sizeof next);
    CHECK(curve_isogeny(&next, &point, &curve, 4));
    CHECK(fp2_equal(&next.a, &shortest));
    CHECK(!fp2_equal(&longest, &shortest));

    // A length is even, four at least, and no more than the points have:
    // another is a mistake of the caller.
    length = 4;
    CHECK(!check_aborts(run_length, &length));
    length = CURVE_TORSION;
    CHECK(!check_aborts(run_length, &length));
    for (size_t i = 0; i < COUNT(wrong); i++) {
        length = wrong[i];
        CHECK(check_aborts(run_length, &length));
    }
}

// The basis of order 2^258 of a curve doubled down to order 2^order.
static struct curve_basis low_basis(size_t v, const struct curve *curve, size_t order)
{
    struct curve_basis basis;
    struct curve_point point;

    curve_basis_from_hint(&basis, curve, NARROW, curve_vectors[v].hint);
    basis = lowered(basis, curve, NARROW - order);
    point = doubled(basis.p, curve, order - 1);
    CHECK(curve_order_two(&point, curve));
    return basis;
}

// A table of sums on points of low order, for the numbers that are
// listed, or for all pairs of numbers below 32 where none are.
static void sums_are(const struct curve_sums *sums, size_t v, size_t order,
                     const char *const (*numbers)[2], size_t count, size_t bits)
{
    enum : size_t { MOST = 1024 };
    const struct curve curve = curve_of(v);
    const struct curve_basis basis = low_basis(v, &curve, order);
    struct curve_point point;
    struct keccak sponge;
    struct fp2 x;
    uint8_t taken[MOST / 8] = {0};
    uint8_t expected[MOST / 8];
    uint8_t digest[64];
    uint8_t expected_digest[sizeof digest];
    uint8_t bytes[FP2_BYTES];

    CHECK(count % 8 == 0 && count <= MOST);
    CHECK(unhex(expected, sizeof expected, sums->taken) == count / 8);
    CHECK(unhex(expected_digest, sizeof expected_digest, sums->digest) == sizeof digest);

    shake256_init(&sponge);
    for (size_t k = 0; k < count; k++) {
        uint64_t m[CURVE_SCALAR_LIMBS] = {k / 32};
        uint64_t n[CURVE_SCALAR_LIMBS] = {k % 32};

        if (numbers != nullptr) {
            number(m, numbers[k][0]);
            number(n, numbers[k][1]);
        }
        if (!curve_combine(&point, m, n, bits, &basis, &curve)) {
            continue;
        }
        taken[k / 8] |= (uint8_t)(1 << k % 8);
        fp2_inv(&x, &point.z);
        fp2_mul(&x, &x, &point.x);
        fp2_encode(bytes, &x);
        keccak_absorb(&sponge, bytes, sizeof bytes);
    }
    keccak_squeeze(&sponge, digest, sizeof digest);
    CHECK_BYTES(taken, expected, count / 8);
    CHECK_BYTES(digest, expected_digest, sizeof digest);
}

// Sums of multiples where the way to a sum comes to a point with a
// coordinate of zero, and for numbers that are made for their limbs.
static void test_sums(void)
{
    const struct curve curve = curve_of(1);
    const struct curve third = curve_of(3);
    const struct curve_basis sixteen = low_basis(3, &third, 4);
    struct curve_basis basis;
    struct curve_point point;
    struct curve_point before;
    uint64_t m[CURVE_SCALAR_LIMBS];
    uint64_t n[CURVE_SCALAR_LIMBS];
    unsigned looks = 0;

    sums_are(&curve_sums_small, 3, 4, nullptr, 1024, 5);
    CHECK(COUNT(curve_sums_numbers) == 256);
    sums_are(&curve_sums_large, 4, 10, curve_sums_numbers, COUNT(curve_sums_numbers), WIDE);

    // Sums that one look at a point on the way refuses alone, for each
    // of the eight looks: nothing is written for them.
    for (size_t v = 0; v < COUNT(curve_alone_vectors); v++) {
        const struct curve_alone_vector *vector = &curve_alone_vectors[v];
        const unsigned long failures = check_failures;

        memset(m, 0, sizeof m);
        memset(n, 0, sizeof n);
        m[0] = vector->m;
        n[0] = vector->n;
        memset(&point, UNWRITTEN, sizeof point);
        before = point;
        CHECK(!curve_combine(&point, m, n, 11, &sixteen, &third));
        CHECK(memcmp(&point, &before, sizeof point) == 0);
        looks |= 1u << vector->look;
        if (check_failures != failures) {
            printf("  on look %u, sum %zu\n", (unsigned)vector->look, v);
        }
    }
    CHECK(looks == 0xff);

    curve_basis_from_hint(&basis, &curve, WIDE, curve_vectors[1].hint);
    for (size_t v = 0; v < COUNT(curve_made_vectors); v++) {
        const struct curve_made_vector *vector = &curve_made_vectors[v];
        const unsigned long failures = check_failures;

        number(m, vector->m);
        number(n, vector->n);
        memset(&point, UNWRITTEN, sizeof point);
        CHECK(curve_combine(&point, m, n, WIDE, &basis, &curve));
        POINT_IS(&point, vector->sum);
        if (check_failures != failures) {
            printf("  on made sum %zu\n", v);
        }
    }
    CHECK(COUNT(curve_made_vectors) == 8);
}

static void run_bits(void *argument)
{
    const struct curve curve = curve_of(1);
    struct curve_basis basis;
    struct curve_point point;
    uint64_t s[CURVE_SCALAR_LIMBS];
    uint64_t t[CURVE_SCALAR_LIMBS];
    bool reached;

    curve_basis_from_hint(&basis, &curve, WIDE, curve_vectors[1].hint);
    number(s, curve_vectors[1].s);
    number(t, curve_vectors[1].t);
    reached = curve_combine(&point, s, t, *(const size_t *)argument, &basis, &curve);
    (void)reached;
}

// A number with the bits from `bits` on cleared, and with them set.
static void cut(uint64_t low[static CURVE_SCALAR_LIMBS], uint64_t high[static CURVE_SCALAR_LIMBS],
                const uint64_t n[static CURVE_SCALAR_LIMBS], size_t bits)
{
    memset(low, 0, 8 * CURVE_SCALAR_LIMBS);
    memset(high, 0, 8 * CURVE_SCALAR_LIMBS);
    for (size_t i = 0; i < 64 * CURVE_SCALAR_LIMBS; i++) {
        const uint64_t bit = UINT64_C(1) << i % 64;

        low[i / 64] |= i < bits ? n[i / 64] & bit : 0;
        high[i / 64] |= i < bits ? n[i / 64] & bit : bit;
    }
}

// Sums by the other ways to them: of numbers that are small, that are a
// limb's power of two or one less, and that have bits above those that
// are asked for.
static void test_numbers(void)
{
    static const uint16_t widths[] = {1,   2,   5,   63,  64,  65,  127, 128, 129, 191, 192,
                                      193, 255, 256, 257, 319, 320, 321, 383, 384, 385, 401};
    const struct curve curve = curve_of(1);
    struct curve_basis basis;
    struct curve_basis turned;
    struct curve_point both;
    struct curve_point point;
    struct curve_point expected;
    uint64_t zero[CURVE_SCALAR_LIMBS] = {0};
    uint64_t one[CURVE_SCALAR_LIMBS] = {1};
    uint64_t n[CURVE_SCALAR_LIMBS];
    uint64_t s[CURVE_SCALAR_LIMBS];
    uint64_t t[CURVE_SCALAR_LIMBS];
    uint64_t low_s[CURVE_SCALAR_LIMBS];
    uint64_t low_t[CURVE_SCALAR_LIMBS];
    uint64_t high_s[CURVE_SCALAR_LIMBS];
    uint64_t high_t[CURVE_SCALAR_LIMBS];
    size_t bits;

    curve_basis_from_hint(&basis, &curve, WIDE, curve_vectors[1].hint);
    // The basis with its two points exchanged, of which P + [n]Q is
    // [n]P + Q of the other; and the sum of the two.
    turned = basis;
    turned.p = basis.q;
    turned.q = basis.p;
    curve_add(&both, &basis.p, &basis.q, &basis.pq);

    for (uint64_t k = 1; k < 20; k++) {
        memset(n, 0, sizeof n);
        n[0] = k;
        curve_multiply(&expected, n, 5, &basis.p, &curve);
        CHECK(sum_is(n, zero, &basis, &curve, &expected));
        curve_multiply(&expected, n, 5, &basis.q, &curve);
        CHECK(sum_is(zero, n, &basis, &curve, &expected));
        curve_multiply(&expected, n, 5, &both, &curve);
        CHECK(sum_is(n, n, &basis, &curve, &expected));
    }
    for (size_t limb = 1; limb < CURVE_SCALAR_LIMBS; limb++) {
        for (size_t less = 0; less < 2; less++) {
            const unsigned long failures = check_failures;

            // 2^(64 limb), and one less.
            memset(n, 0, sizeof n);
            n[limb] = 1;
            if (less == 1) {
                memset(n, 0xff, 8 * limb);
                n[limb] = 0;
            }
            curve_multiply(&expected, n, WIDE, &basis.p, &curve);
            CHECK(sum_is(n, zero, &basis, &curve, &expected));
            curve_multiply(&expected, n, WIDE, &basis.q, &curve);
            CHECK(sum_is(zero, n, &basis, &curve, &expected));
            curve_multiply(&expected, n, WIDE, &both, &curve);
            CHECK(sum_is(n, n, &basis, &curve, &expected));
            CHECK(curve_ladder(&expected, n, WIDE, &basis, &curve));
            CHECK(sum_is(one, n, &basis, &curve, &expected));
            CHECK(curve_ladder(&expected, n, WIDE, &turned, &curve));
            CHECK(sum_is(n, one, &basis, &curve, &expected));
            if (check_failures != failures) {
                printf("  on limb %zu, %zu less\n", limb, less);
            }
        }
    }

    // The bits from `bits` on are not part of a number, whatever they
    // hold: for a sum of multiples, for a ladder and for a multiple.
    number(s, curve_vectors[1].s);
    number(t, curve_vectors[1].t);
    for (size_t i = 0; i < COUNT(widths); i++) {
        const unsigned long failures = check_failures;
        bool reached;

        bits = widths[i];
        cut(low_s, high_s, s, bits);
        cut(low_t, high_t, t, bits);
        reached = curve_combine(&expected, low_s, low_t, WIDE, &basis, &curve);
        CHECK(reached || bits < 3);
        memset(&point, UNWRITTEN, sizeof point);
        CHECK(curve_combine(&point, high_s, high_t, bits, &basis, &curve) == reached);
        CHECK(!reached || curve_equal(&point, &expected));
        memset(&point, UNWRITTEN, sizeof point);
        CHECK(curve_combine(&point, low_s, low_t, bits, &basis, &curve) == reached);
        CHECK(!reached || curve_equal(&point, &expected));

        CHECK(curve_ladder(&expected, low_s, WIDE, &basis, &curve));
        CHECK(curve_ladder(&point, high_s, bits, &basis, &curve));
        CHECK(curve_equal(&point, &expected));
        curve_multiply(&expected, low_t, WIDE, &basis.p, &curve);
        curve_multiply(&point, high_t, bits, &basis.p, &curve);
        CHECK(curve_equal(&point, &expected));
        if (check_failures != failures) {
            printf("  on %zu bits\n", bits);
        }
    }

    // Four times a number has to fit the limbs: more bits than leave
    // room for that are a mistake of the caller.
    bits = 64 * CURVE_SCALAR_LIMBS - 2;
    CHECK(!check_aborts(run_bits, &bits));
    bits++;
    CHECK(check_aborts(run_bits, &bits));
}

static void run_isogeny(void *argument)
{
    const struct curve curve = curve_of(2);
    struct curve_basis basis;
    struct curve_point kernel;
    struct curve next;
    uint64_t m[CURVE_SCALAR_LIMBS];

    (void)argument;
    curve_basis_from_hint(&basis, &curve, NARROW, curve_vectors[2].hint);
    number(m, curve_vectors[2].m);
    CHECK(curve_ladder(&kernel, m, CHALLENGE, &basis, &curve));
    CHECK(curve_isogeny(&next, &kernel, &curve, NARROW));
}

static void run_combine(void *argument)
{
    const struct curve curve = curve_of(2);
    struct curve_basis basis;
    struct curve_point point;
    uint64_t s[CURVE_SCALAR_LIMBS];
    uint64_t t[CURVE_SCALAR_LIMBS];

    (void)argument;
    curve_basis_from_hint(&basis, &curve, WIDE, curve_vectors[2].hint);
    number(s, curve_vectors[2].s);
    number(t, curve_vectors[2].t);
    CHECK(curve_combine(&point, s, t, WIDE, &basis, &curve));
}

// The stack that the functions take stays below 32 KiB, as that of every
// function of the product does on the processor.
static void test_stack(void)
{
    enum : size_t { MOST = 32 * 1024 };

    CHECK(check_stack(run_isogeny, nullptr).len < MOST);
    CHECK(check_stack(run_combine, nullptr).len < MOST);
}

void test_sqisign_curve(void)
{
    test_vectors();
    test_hints();
    test_refused();
    test_lengths();
    test_sums();
    test_numbers();
    test_stack();
}
