// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

// Tests of the parts of theta.c. Nothing outside that file can call
// them, yet some have to be tested directly: a chain looks at numbers
// that no kernel of the tests shows it, a surface with a coordinate of
// zero among them, and only a call of the part itself can put them
// there.
//
// So this file is theta.c with tests after it. The function that theta.c
// offers is renamed here, to leave the name to the core that the other
// tests call.
#define theta_chain theta_parts_chain

#include "sqisign/theta/theta.c"

#include "test/check.h"
#include "test/sqisign_theta/vectors.h"
#include "test/suites.h"

#include <stdio.h>
#include <string.h>

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

enum { UNWRITTEN = 0x5c };

static struct theta_work work;

static struct fp2 element(const char *hex)
{
    uint8_t bytes[FP2_BYTES];
    struct fp2 a;

    memset(&a, UNWRITTEN, sizeof a);
    CHECK(unhex(bytes, sizeof bytes, hex) == sizeof bytes);
    CHECK(fp2_decode(&a, bytes));
    return a;
}

// An element that is drawn by a number: none of them is zero, and no two
// are equal.
static struct fp2 drawn(uint64_t n)
{
    struct fp2 a;
    struct fp2 b;

    fp2_set(&a, 0x9e3779b97f4a7c15 * (2 * n + 1));
    fp_set(&a.im, 0xc2b2ae3d27d4eb4f * (2 * n + 3));
    b = a;
    for (size_t i = 0; i < 9; i++) {
        fp2_sqr(&b, &b);
        fp2_add(&b, &b, &a);
    }
    return b;
}

static struct theta_point drawn_point(uint64_t n)
{
    return (struct theta_point){drawn(4 * n), drawn(4 * n + 1), drawn(4 * n + 2),
                                drawn(4 * n + 3)};
}

static bool same(const struct theta_point *p, const struct theta_point *q)
{
    return fp2_equal(&p->x, &q->x) && fp2_equal(&p->y, &q->y) && fp2_equal(&p->z, &q->z) &&
           fp2_equal(&p->t, &q->t);
}

// The surface that a chain comes to before it is split, for every chain
// of the answers that comes so far: its neutral point is the model's,
// number for number.
static void test_null(void)
{
    size_t ends = 0;

    for (size_t v = 0; v < COUNT(theta_vectors); v++) {
        const struct theta_vector *vector = &theta_vectors[v];
        const unsigned long failures = check_failures;
        const struct fp2 a = element(vector->first);
        const struct fp2 b = element(vector->second);
        const bool ended = vector->null[0][0] != '\0';
        struct theta_point null;
        struct theta_point expected;
        struct curve_point kernel[4];
        struct curve first;
        struct curve second;

        CHECK(curve_set(&first, &a) && curve_set(&second, &b));
        for (size_t s = 0; s < 4; s++) {
            fp2_set(&kernel[s].x, 1);
            fp2_set(&kernel[s].z, 0);
            if (vector->kernel[s][0] != '\0') {
                kernel[s].x = element(vector->kernel[s]);
                fp2_set(&kernel[s].z, 1);
            }
        }
        memset(&work, UNWRITTEN, sizeof work);
        work.structure.doubles = false;
        CHECK(theta_steps(&work, &first, &second, kernel, vector->length) == ended);
        // A chain that leads to a curve has come to its last surface.
        CHECK(ended || vector->codomain[0] == '\0');
        if (ended) {
            expected = (struct theta_point){element(vector->null[0]), element(vector->null[1]),
                                            element(vector->null[2]), element(vector->null[3])};
            theta_dual_null(&null, &work.structure);
            CHECK(same(&null, &expected));
            ends++;
        }
        if (check_failures != failures) {
            printf("  on chain %zu, %s\n", v, vector->what);
        }
    }
    CHECK(ends == 41);
}

// A point of whose squares the transform has a zero in one place, and
// nowhere else: three coordinates are drawn, and the last is a root of
// what the place asks its square to be, for the first draw that has one.
static struct theta_point with_zero(size_t place, uint64_t draw)
{
    // The signs with which the four squares make each coordinate of the
    // transform.
    static const bool minus[4][4] = {
        {false, false, false, false},
        {false, true, false, true},
        {false, false, true, true},
        {false, true, true, false},
    };
    struct theta_point p;
    struct theta_point squared;
    struct fp2 square;
    struct fp2 sum;

    for (;; draw++) {
        const struct fp2 *numbers[3] = {&p.x, &p.y, &p.z};

        p = drawn_point(draw);
        fp2_set(&sum, 0);
        for (size_t i = 0; i < 3; i++) {
            fp2_sqr(&square, numbers[i]);
            if (minus[place][i]) {
                fp2_sub(&sum, &sum, &square);
            } else {
                fp2_add(&sum, &sum, &square);
            }
        }
        if (!minus[place][3]) {
            fp2_neg(&sum, &sum);
        }
        if (fp2_is_square(&sum)) {
            fp2_sqrt(&p.t, &sum);
            break;
        }
    }
    theta_squared(&squared, &p);
    CHECK(fp2_is_zero(&squared.x) == (place == 0) && fp2_is_zero(&squared.y) == (place == 1));
    CHECK(fp2_is_zero(&squared.z) == (place == 2) && fp2_is_zero(&squared.t) == (place == 3));
    return p;
}

// A step looks at the numbers of its two points before it divides by
// them, and at what makes them a kernel.
static void test_step(void)
{
    struct fp2 i;

    fp2_set(&i, 0);
    fp_set(&i.im, 1);
    for (size_t dual = 0; dual < 2; dual++) {
        struct theta_structure structure;
        struct theta_point first = drawn_point(10 + dual);
        struct theta_point second = drawn_point(20 + dual);
        struct theta_point a;
        struct theta_point b;
        struct fp2 left;
        struct fp2 right;

        // Two points that are no kernel are refused where the step is
        // checked, and taken where it is not: the surface is then made
        // of the transforms of their squares, x, y, z, t and x', y',
        // z', t'. Its inverses are y t' z', x z' t', y t' x' and
        // x z' y', and its parts x', x, y and y'.
        memset(&structure, UNWRITTEN, sizeof structure);
        structure.doubles = true;
        CHECK(!theta_step(&structure, &first, &second, dual == 1, true));
        structure.doubles = true;
        CHECK(theta_step(&structure, &first, &second, dual == 1, false));
        // Nothing is ready for a doubling on the new surface.
        CHECK(!structure.doubles);
        a = first;
        b = second;
        if (dual == 1) {
            theta_hadamard(&a, &a);
            theta_hadamard(&b, &b);
        }
        theta_squared(&a, &a);
        theta_squared(&b, &b);
        fp2_mul(&left, &a.y, &b.t);
        fp2_mul(&right, &left, &b.z);
        CHECK(fp2_equal(&structure.inv_dual.x, &right));
        fp2_mul(&right, &left, &b.x);
        CHECK(fp2_equal(&structure.inv_dual.z, &right));
        fp2_mul(&left, &a.x, &b.z);
        fp2_mul(&right, &left, &b.t);
        CHECK(fp2_equal(&structure.inv_dual.y, &right));
        fp2_mul(&right, &left, &b.y);
        CHECK(fp2_equal(&structure.inv_dual.t, &right));
        CHECK(fp2_equal(&structure.parts.x, &b.x) && fp2_equal(&structure.parts.y, &a.x));
        CHECK(fp2_equal(&structure.parts.z, &a.y) && fp2_equal(&structure.parts.t, &b.y));

        // A number of zero where the step divides: each of the six
        // alone. The rule of a kernel is that z y t' x' is t x z' y':
        // beside the zero the first point has z or t of zero, so that
        // the rule holds, with nothing on either side, and is no reason
        // to refuse.
        for (size_t which = 0; which < 6; which++) {
            if (which < 4) {
                // x', y', z' or t', with t, z, z or t.
                second = with_zero(which, 300 + 10 * which);
                first = with_zero(which == 0 || which == 3 ? 3 : 2, 400 + 10 * which);
            } else {
                // x with z: a point x, ix, z, iz. And y with t: a point
                // x, x, z, z.
                second = drawn_point(40 + which);
                first = drawn_point(50 + which);
                first.y = first.x;
                first.t = first.z;
                if (which == 4) {
                    fp2_mul(&first.y, &first.y, &i);
                    fp2_mul(&first.t, &first.t, &i);
                }
            }
            theta_squared(&a, &first);
            theta_squared(&b, &second);
            fp2_mul(&left, &a.z, &a.y);
            fp2_mul(&left, &left, &b.t);
            fp2_mul(&left, &left, &b.x);
            fp2_mul(&right, &a.t, &a.x);
            fp2_mul(&right, &right, &b.z);
            fp2_mul(&right, &right, &b.y);
            CHECK(fp2_is_zero(&left) && fp2_is_zero(&right));
            CHECK(fp2_is_zero(&b.x) + fp2_is_zero(&b.y) + fp2_is_zero(&b.z) + fp2_is_zero(&b.t) +
                      fp2_is_zero(&a.x) + fp2_is_zero(&a.y) == 1);
            if (dual == 1) {
                // The same points in the dual form, up to a factor.
                theta_hadamard(&first, &first);
                theta_hadamard(&second, &second);
            }
            CHECK(!theta_step(&structure, &first, &second, dual == 1, true));
            CHECK(theta_step(&structure, &first, &second, dual == 1, false));
        }
        // The last two numbers of the first point are not divided by:
        // with both of zero the rule of a kernel holds, and the step is
        // taken. A point x, y, x, y has them so.
        first = drawn_point(60 + dual);
        second = drawn_point(70 + dual);
        first.z = first.x;
        first.t = first.y;
        theta_squared(&a, &first);
        CHECK(fp2_is_zero(&a.z) && fp2_is_zero(&a.t) && !fp2_is_zero(&a.x) && !fp2_is_zero(&a.y));
        if (dual == 1) {
            theta_hadamard(&first, &first);
            theta_hadamard(&second, &second);
        }
        CHECK(theta_step(&structure, &first, &second, dual == 1, true));
    }
}

// The first step looks at the numbers of its two points in the same way.
static void test_glue_null(void)
{
    struct theta_gluing gluing;
    struct theta_point a = drawn_point(30);
    struct theta_point b = drawn_point(31);
    struct theta_point codomain;
    struct fp2 product;
    struct fp2 other;

    fp2_set(&a.t, 0);
    fp2_set(&b.t, 0);
    memset(&gluing, UNWRITTEN, sizeof gluing);
    CHECK(theta_glue_null(&gluing, &a, &b));
    // The neutral point is the transform of x x', y x', x z' and
    // nothing.
    fp2_mul(&codomain.x, &a.x, &b.x);
    fp2_mul(&codomain.y, &a.y, &b.x);
    fp2_mul(&codomain.z, &a.x, &b.z);
    fp2_set(&codomain.t, 0);
    // The inverses of the two images: z y x' twice and x y z' twice;
    // and y' x z', x' y z', and both again.
    fp2_mul(&product, &a.z, &codomain.y);
    fp2_mul(&other, &a.y, &b.z);
    fp2_mul(&other, &other, &a.x);
    CHECK(fp2_equal(&gluing.inverses[0].x, &product) && fp2_equal(&gluing.inverses[0].y, &product));
    CHECK(fp2_equal(&gluing.inverses[0].z, &other) && fp2_equal(&gluing.inverses[0].t, &other));
    fp2_mul(&product, &b.y, &codomain.z);
    fp2_mul(&other, &a.y, &b.z);
    fp2_mul(&other, &other, &b.x);
    CHECK(fp2_equal(&gluing.inverses[1].x, &product) && fp2_equal(&gluing.inverses[1].z, &product));
    CHECK(fp2_equal(&gluing.inverses[1].y, &other) && fp2_equal(&gluing.inverses[1].t, &other));
    theta_hadamard(&codomain, &codomain);
    CHECK(same(&gluing.codomain, &codomain));

    // The last number of either is zero for a kernel of a gluing.
    for (size_t which = 0; which < 2; which++) {
        struct theta_point one = a;
        struct theta_point two = b;

        fp2_set(which == 0 ? &one.t : &two.t, 1);
        CHECK(!theta_glue_null(&gluing, &one, &two));
    }
    // And of the others, the five that are divided by are not.
    for (size_t which = 0; which < 6; which++) {
        struct theta_point one = a;
        struct theta_point two = b;
        struct fp2 *zero = which == 0   ? &one.x
                           : which == 1 ? &two.x
                           : which == 2 ? &one.y
                           : which == 3 ? &two.z
                           : which == 4 ? &one.z
                                        : &two.y;

        fp2_set(zero, 0);
        // The y of the second point is divided by nowhere.
        CHECK(theta_glue_null(&gluing, &one, &two) == (which == 5));
    }
}

// The first step from points of order eight, and from points of which
// one is of another order: of these the order alone is the reason to
// refuse, as the model says.
static void test_glue(void)
{
    size_t glued = 0;

    for (size_t v = 0; v < COUNT(theta_glue_vectors); v++) {
        const struct theta_glue_vector *vector = &theta_glue_vectors[v];
        const struct fp2 a = element(vector->first);
        const struct fp2 b = element(vector->second);
        struct theta_gluing gluing;
        struct curve_point points[4];
        const struct curve_point *first[2] = {&points[0], &points[1]};
        const struct curve_point *second[2] = {&points[2], &points[3]};
        const struct curve *curves[2];
        struct curve one;
        struct curve other;

        CHECK(curve_set(&one, &a) && curve_set(&other, &b));
        curves[0] = &one;
        curves[1] = &other;
        for (size_t s = 0; s < 4; s++) {
            points[s].x = element(vector->points[s]);
            fp2_set(&points[s].z, 1);
        }
        CHECK(theta_glue(&gluing, curves, first, second) == vector->glued);
        glued += vector->glued;
    }
    CHECK(glued == 1 && COUNT(theta_glue_vectors) == 5);
}

// A structure whose neutral point, in the form of a product, has the
// four numbers that are given.
static struct theta_structure structure_of(const struct theta_point *product)
{
    struct theta_structure structure;
    struct theta_point null;

    // x + z, y + t, y - t and x - z of the neutral point are given.
    fp2_add(&null.x, &product->x, &product->t);
    fp2_half(&null.x, &null.x);
    fp2_sub(&null.z, &product->x, &product->t);
    fp2_half(&null.z, &null.z);
    fp2_add(&null.y, &product->y, &product->z);
    fp2_half(&null.y, &null.y);
    fp2_sub(&null.t, &product->y, &product->z);
    fp2_half(&null.t, &null.t);
    memset(&structure, UNWRITTEN, sizeof structure);
    fp2_set(&structure.parts.x, 1);
    fp2_set(&structure.parts.t, 1);
    structure.parts.y = null.x;
    structure.parts.z = null.y;
    structure.inv_dual.t = null.z;
    structure.inv_dual.z = null.t;
    return structure;
}

// The neutral point of a product of two curves is the product of theirs:
// of a : b and c : d it is a c, a d, b c and b d.
static struct theta_point product_of(const struct fp2 *a, const struct fp2 *b, const struct fp2 *c,
                                     const struct fp2 *d)
{
    struct theta_point product;

    fp2_mul(&product.x, a, c);
    fp2_mul(&product.y, a, d);
    fp2_mul(&product.z, b, c);
    fp2_mul(&product.t, b, d);
    return product;
}

// The last surface is split where it is a product of two curves, and
// nowhere else.
static void test_split(void)
{
    const struct fp2 a = drawn(100);
    const struct fp2 b = drawn(101);
    const struct fp2 c = drawn(102);
    const struct fp2 d = drawn(103);
    struct theta_structure structure;
    struct theta_point product;
    struct curve codomain;
    struct curve expected;
    struct curve before;
    struct fp2 other;
    struct fp2 i;

    // The first curve is that of a : b, whatever the second is.
    product = product_of(&a, &b, &c, &d);
    structure = structure_of(&product);
    memset(&codomain, UNWRITTEN, sizeof codomain);
    CHECK(theta_split(&codomain, &structure));
    CHECK(curve_from_theta(&expected, &a, &b));
    CHECK(fp2_equal(&codomain.a, &expected.a) && fp2_equal(&codomain.a24, &expected.a24));
    product = product_of(&a, &b, &d, &c);
    structure = structure_of(&product);
    CHECK(theta_split(&codomain, &structure));
    CHECK(fp2_equal(&codomain.a, &expected.a));

    memset(&codomain, UNWRITTEN, sizeof codomain);
    before = codomain;
    // No product: one number is another.
    product = product_of(&a, &b, &c, &d);
    fp2_add(&product.t, &product.t, &product.x);
    structure = structure_of(&product);
    CHECK(!theta_split(&codomain, &structure));
    // Numbers of the second curve that are those of no curve: equal, one
    // minus the other, and one i times the other, whose fourth powers
    // are equal.
    fp2_set(&i, 0);
    fp_set(&i.im, 1);
    for (size_t which = 0; which < 3; which++) {
        other = c;
        if (which == 1) {
            fp2_neg(&other, &c);
        } else if (which == 2) {
            fp2_mul(&other, &c, &i);
        }
        product = product_of(&a, &b, &c, &other);
        structure = structure_of(&product);
        CHECK(!theta_split(&codomain, &structure));
    }
    // And of the first curve.
    product = product_of(&a, &a, &c, &d);
    structure = structure_of(&product);
    CHECK(!theta_split(&codomain, &structure));
    // Coordinates of zero. The second and the last of zero are refused
    // for that alone: the rest of what is looked at holds for them.
    fp2_set(&other, 0);
    product = product_of(&a, &b, &c, &other);
    structure = structure_of(&product);
    CHECK(fp2_is_zero(&product.y) && fp2_is_zero(&product.t) && !fp2_is_zero(&product.x));
    CHECK(!theta_split(&codomain, &structure));
    product = product_of(&a, &other, &c, &d);
    structure = structure_of(&product);
    CHECK(!theta_split(&codomain, &structure));
    product = product_of(&other, &b, &c, &d);
    structure = structure_of(&product);
    CHECK(!theta_split(&codomain, &structure));
    product = product_of(&a, &b, &other, &d);
    structure = structure_of(&product);
    CHECK(!theta_split(&codomain, &structure));
    CHECK(memcmp(&codomain, &before, sizeof codomain) == 0);
}

// The symmetric elements of two points that are no basis of the points
// of order four: none.
static void test_symmetric(void)
{
    struct theta_symmetric elements;
    struct theta_symmetric before;
    struct curve_point p = {drawn(200), drawn(201)};
    struct curve_point q = {drawn(202), drawn(203)};
    struct fp2 matrix[4][4];
    struct curve_point first[2];
    struct curve_point second[2];

    memset(&elements, UNWRITTEN, sizeof elements);
    before = elements;
    CHECK(!theta_symmetric(&elements, &p, &q));
    CHECK(memcmp(&elements, &before, sizeof elements) == 0);
    // With x of one in the first point they are a case of the six, and
    // a matrix asks for one on either curve.
    q.z = q.x;
    CHECK(theta_symmetric(&elements, &q, &p));
    first[0] = q;
    second[0] = p;
    first[1] = p;
    second[1] = q;
    CHECK(theta_matrix(matrix, first, second));
    p.z = drawn(204);
    q.z = drawn(205);
    first[1] = p;
    second[1] = q;
    CHECK(!theta_matrix(matrix, first, second));
    first[1] = first[0];
    second[1] = second[0];
    first[0] = p;
    second[0] = q;
    CHECK(!theta_matrix(matrix, first, second));
}

// The ladder of the first step against the sums and the multiples of
// curve.h.
static void test_ladder(void)
{
    const struct fp2 a = element(theta_vectors[0].first);
    struct curve_point pair[2];
    struct curve_point twice;
    struct curve_point sum;
    struct curve_point base;
    struct curve_point multiple;
    struct curve curve;
    uint64_t n[CURVE_SCALAR_LIMBS] = {0};

    CHECK(curve_set(&curve, &a));
    base.x = element(theta_vectors[0].kernel[0]);
    fp2_set(&base.z, 1);
    pair[0] = base;
    fp2_set(&pair[1].x, 1);
    fp2_set(&pair[1].z, 0);
    twice = pair[0];
    sum = pair[1];
    for (size_t turns = 1; turns <= 70; turns++) {
        theta_ladder(pair, &base.x, 1, &curve);
        // A turn is a doubling and a sum with the point for the
        // difference, number for number.
        curve_double_add(&twice, &sum, &twice, &sum, &base, &curve);
        CHECK(fp2_equal(&pair[0].x, &twice.x) && fp2_equal(&pair[0].z, &twice.z));
        CHECK(fp2_equal(&pair[1].x, &sum.x) && fp2_equal(&pair[1].z, &sum.z));
        // 2^turns times the point, and one less.
        memset(n, 0, sizeof n);
        n[turns / 64] = UINT64_C(1) << turns % 64;
        curve_multiply(&multiple, n, turns + 1, &base, &curve);
        CHECK(curve_equal(&pair[0], &multiple));
        n[turns / 64] = 0;
        memset(n, 0xff, turns / 8);
        n[turns / 64] |= (UINT64_C(1) << turns % 64) - 1;
        curve_multiply(&multiple, n, turns + 1, &base, &curve);
        CHECK(curve_equal(&pair[1], &multiple));
    }
    // Many turns at once are those turns.
    pair[0] = base;
    fp2_set(&pair[1].x, 1);
    fp2_set(&pair[1].z, 0);
    theta_ladder(pair, &base.x, 70, &curve);
    CHECK(fp2_equal(&pair[0].x, &twice.x) && fp2_equal(&pair[1].z, &sum.z));
    theta_ladder(pair, &base.x, 0, &curve);
    CHECK(fp2_equal(&pair[0].x, &twice.x) && fp2_equal(&pair[1].z, &sum.z));
}

void test_sqisign_theta_parts(void)
{
    test_null();
    test_step();
    test_glue();
    test_glue_null();
    test_split();
    test_symmetric();
    test_ladder();
}
