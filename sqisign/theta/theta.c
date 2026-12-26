// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "sqisign/theta/theta.h"

#include <assert.h>

// A point of order four on a curve as it adds to the points of the
// curve, in the numbers X : Z: a matrix of two rows of which the last
// entry is minus the first, so three entries. A basis of the points of
// order four gives three of them, for its two points and their sum, and
// a factor that they are short of.
struct theta_symmetric {
    struct fp2 factor;
    struct fp2 first[3];
    struct fp2 second[3];
    struct fp2 sum[3];
};

// The transform of Hadamard (algorithm 4.111).
static void theta_hadamard(struct theta_point *out, const struct theta_point *p)
{
    struct fp2 t1;
    struct fp2 t2;
    struct fp2 t3;
    struct fp2 t4;

    fp2_add(&t1, &p->x, &p->y);
    fp2_sub(&t2, &p->x, &p->y);
    fp2_add(&t3, &p->z, &p->t);
    fp2_sub(&t4, &p->z, &p->t);
    fp2_add(&out->x, &t1, &t3);
    fp2_add(&out->y, &t2, &t4);
    fp2_sub(&out->z, &t1, &t3);
    fp2_sub(&out->t, &t2, &t4);
}

static void theta_squares(struct theta_point *out, const struct theta_point *p)
{
    fp2_sqr(&out->x, &p->x);
    fp2_sqr(&out->y, &p->y);
    fp2_sqr(&out->z, &p->z);
    fp2_sqr(&out->t, &p->t);
}

static void theta_products(struct theta_point *out, const struct theta_point *p,
                           const struct theta_point *q)
{
    fp2_mul(&out->x, &p->x, &q->x);
    fp2_mul(&out->y, &p->y, &q->y);
    fp2_mul(&out->z, &p->z, &q->z);
    fp2_mul(&out->t, &p->t, &q->t);
}

// The transform of the squares.
static void theta_squared(struct theta_point *out, const struct theta_point *p)
{
    theta_squares(out, p);
    theta_hadamard(out, out);
}

// The inverses of four coordinates, times the product of them all:
// y z t, x z t, x y t and x y z (algorithm 4.110).
static void theta_inverse(struct theta_point *out, const struct theta_point *p)
{
    struct fp2 xy;
    struct fp2 zt;
    struct theta_point inverse;

    fp2_mul(&xy, &p->x, &p->y);
    fp2_mul(&zt, &p->z, &p->t);
    fp2_mul(&inverse.x, &p->y, &zt);
    fp2_mul(&inverse.y, &p->x, &zt);
    fp2_mul(&inverse.z, &p->t, &xy);
    fp2_mul(&inverse.t, &p->z, &xy);
    *out = inverse;
}

// The neutral point of a surface in the dual form, from the parts that a
// step left of it.
static void theta_dual_null(struct theta_point *null, const struct theta_structure *structure)
{
    struct fp2 product;

    fp2_mul(&product, &structure->parts.x, &structure->parts.t);
    fp2_mul(&null->x, &product, &structure->parts.y);
    fp2_mul(&null->y, &product, &structure->parts.z);
    null->z = structure->inv_dual.t;
    null->t = structure->inv_dual.z;
}

// Twice a point (algorithm 4.114).
static void theta_double(struct theta_point *twice, struct theta_structure *structure,
                         const struct theta_point *p)
{
    if (!structure->doubles) {
        theta_dual_null(&structure->inv_squared, structure);
        theta_squared(&structure->inv_squared, &structure->inv_squared);
        theta_inverse(&structure->inv_squared, &structure->inv_squared);
        structure->doubles = true;
    }
    theta_squared(twice, p);
    theta_squares(twice, twice);
    theta_products(twice, twice, &structure->inv_squared);
    theta_hadamard(twice, twice);
    theta_products(twice, twice, &structure->inv_dual);
}

// A step from the two points of order eight that lie over its kernel:
// the surface that it leads to (algorithm 4.116). The points are given
// in the dual form after the first of these steps. Where it is checked,
// it returns false for points whose numbers show another surface than
// the chain expects: a product on the way, or a kernel that is none
// (algorithm 4.115).
static bool theta_step(struct theta_structure *structure, const struct theta_point *first,
                       const struct theta_point *second, bool dual, bool checked)
{
    struct theta_point a;
    struct theta_point b;
    struct fp2 t1;
    struct fp2 t2;

    a = *first;
    b = *second;
    if (dual) {
        theta_hadamard(&a, &a);
        theta_hadamard(&b, &b);
    }
    theta_squared(&a, &a);
    theta_squared(&b, &b);
    if (checked && (fp2_is_zero(&b.x) || fp2_is_zero(&b.y) || fp2_is_zero(&b.z) ||
                    fp2_is_zero(&b.t) || fp2_is_zero(&a.x) || fp2_is_zero(&a.y))) {
        return false;
    }
    fp2_mul(&t1, &a.y, &b.t);
    fp2_mul(&t2, &a.x, &b.z);
    fp2_mul(&structure->inv_dual.x, &t1, &b.z);
    fp2_mul(&structure->inv_dual.y, &t2, &b.t);
    fp2_mul(&structure->inv_dual.z, &t1, &b.x);
    fp2_mul(&structure->inv_dual.t, &t2, &b.y);
    structure->parts.x = b.x;
    structure->parts.y = a.x;
    structure->parts.z = a.y;
    structure->parts.t = b.y;
    structure->doubles = false;
    if (checked) {
        fp2_mul(&t1, &a.z, &structure->inv_dual.z);
        fp2_mul(&t2, &a.t, &structure->inv_dual.t);
        if (!fp2_equal(&t1, &t2)) {
            return false;
        }
    }
    return true;
}

// Carries a point through a step (algorithm 4.117).
static void theta_image(struct theta_point *p, const struct theta_structure *structure, bool dual)
{
    if (dual) {
        theta_hadamard(p, p);
    }
    theta_squared(p, p);
    theta_products(p, p, &structure->inv_dual);
}

// The symmetric elements of a basis of the points of order four, as the
// code of the authors computes them. One of the two points and their sum
// lies over the point (0, 0), with x of one or minus one, and the three
// elements are written by which it is. Returns false where none does:
// the two are no such basis then.
static bool theta_symmetric(struct theta_symmetric *elements, const struct curve_point *p,
                            const struct curve_point *q)
{
    const struct curve_point *other = p;
    struct fp2 sum_p;
    struct fp2 difference_p;
    struct fp2 sum_q;
    struct fp2 difference_q;
    struct fp2 across;
    struct fp2 back;
    struct fp2 plus;
    struct fp2 minus;
    struct fp2 xx;
    struct fp2 zz;
    struct fp2 squares;
    struct fp2 twice;
    unsigned which;

    fp2_add(&sum_p, &p->x, &p->z);
    fp2_sub(&difference_p, &p->x, &p->z);
    fp2_add(&sum_q, &q->x, &q->z);
    fp2_sub(&difference_q, &q->x, &q->z);
    // The sum of the two has x of one or minus one where
    // i (Xp + Zp) (Xq - Zq) is minus or plus (Xp - Zp) (Xq + Zq). For a
    // basis of the points of order four one of the six cases holds.
    fp2_mul(&across, &sum_p, &difference_q);
    fp2_times_i(&across, &across, true);
    fp2_mul(&back, &sum_q, &difference_p);
    fp2_add(&plus, &across, &back);
    fp2_sub(&minus, &across, &back);
    if (fp2_is_zero(&minus)) {
        which = 5;
    } else if (fp2_is_zero(&plus)) {
        which = 4;
    } else if (fp2_is_zero(&sum_q)) {
        which = 3;
    } else if (fp2_is_zero(&difference_q)) {
        which = 2;
    } else if (fp2_is_zero(&sum_p)) {
        which = 1;
    } else if (fp2_is_zero(&difference_p)) {
        which = 0;
    } else {
        return false;
    }
    if (which / 2 == 0) {
        other = q;
    }

    // Of the point that does not lie over (0, 0), or of the first where
    // the sum does: X^2 - Z^2, X^2 + Z^2 and 2 X Z.
    fp2_sqr(&xx, &other->x);
    fp2_sqr(&zz, &other->z);
    fp2_sub(&elements->factor, &xx, &zz);
    fp2_add(&squares, &xx, &zz);
    fp2_mul(&twice, &other->x, &other->z);
    fp2_add(&twice, &twice, &twice);

    fp2_neg(&elements->first[0], &squares);
    elements->first[1] = twice;
    fp2_neg(&elements->first[2], &twice);
    fp2_set(&elements->second[0], 0);
    if (which % 2 == 1) {
        elements->second[1] = elements->factor;
    } else {
        fp2_neg(&elements->second[1], &elements->factor);
    }
    elements->second[2] = elements->second[1];
    if (which / 2 == 0) {
        for (size_t i = 0; i < 3; i++) {
            fp2_swap(&elements->first[i], &elements->second[i], true);
        }
    }
    fp2_times_i(&elements->sum[0], &twice, which == 0 || which == 3 || which == 4);
    fp2_times_i(&elements->sum[1], &squares, which == 1 || which == 2 || which == 5);
    fp2_neg(&elements->sum[2], &elements->sum[1]);
    if (which / 2 == 2) {
        for (size_t i = 0; i < 3; i++) {
            fp2_swap(&elements->second[i], &elements->sum[i], true);
        }
    }
    return true;
}

// The matrix of a gluing from the points of order four over its kernel,
// two on either curve (algorithm 4.119). Returns false where the points
// of a curve are no basis of its points of order four.
static bool theta_matrix(struct fp2 matrix[4][4], const struct curve_point first[static 2],
                         const struct curve_point second[static 2])
{
    struct theta_symmetric g;
    struct theta_symmetric h;
    struct fp2 factor;
    struct fp2 product;

    if (!theta_symmetric(&g, &first[0], &second[0]) ||
        !theta_symmetric(&h, &first[1], &second[1])) {
        return false;
    }
    fp2_mul(&factor, &g.factor, &h.factor);
    // The first row: by the entries of the elements of either curve.
    for (size_t i = 0; i < 2; i++) {
        for (size_t j = 0; j < 2; j++) {
            struct fp2 *entry = &matrix[0][2 * i + j];

            fp2_mul(entry, &g.first[i], &h.first[j]);
            fp2_mul(&product, &g.second[i], &h.second[j]);
            fp2_add(entry, entry, &product);
            fp2_mul(&product, &g.sum[i], &h.sum[j]);
            fp2_sub(entry, entry, &product);
        }
    }
    fp2_add(&matrix[0][0], &matrix[0][0], &factor);
    // The second row is the first acted on by an element of the second
    // curve, the third by one of the first, and the last by both.
    for (size_t j = 0; j < 4; j += 2) {
        fp2_mul(&matrix[1][j], &h.second[0], &matrix[0][j]);
        fp2_mul(&product, &h.second[2], &matrix[0][j + 1]);
        fp2_add(&matrix[1][j], &matrix[1][j], &product);
        fp2_mul(&matrix[1][j + 1], &h.second[1], &matrix[0][j]);
        fp2_mul(&product, &h.second[0], &matrix[0][j + 1]);
        fp2_sub(&matrix[1][j + 1], &matrix[1][j + 1], &product);
    }
    for (size_t row = 0; row < 2; row++) {
        for (size_t j = 0; j < 2; j++) {
            fp2_mul(&matrix[row + 2][j], &g.first[0], &matrix[row][j]);
            fp2_mul(&product, &g.first[2], &matrix[row][j + 2]);
            fp2_add(&matrix[row + 2][j], &matrix[row + 2][j], &product);
            fp2_mul(&matrix[row + 2][j + 2], &g.first[1], &matrix[row][j]);
            fp2_mul(&product, &g.first[0], &matrix[row][j + 2]);
            fp2_sub(&matrix[row + 2][j + 2], &matrix[row + 2][j + 2], &product);
        }
    }
    // What the rows are short of.
    for (size_t j = 0; j < 4; j++) {
        fp2_mul(&matrix[0][j], &matrix[0][j], &factor);
        fp2_mul(&matrix[1][j], &matrix[1][j], &g.factor);
        fp2_mul(&matrix[2][j], &matrix[2][j], &h.factor);
    }
    return true;
}

// The matrix times four numbers, the last of which is taken for zero
// where it is said to be (algorithm 4.120).
static void theta_apply(struct theta_point *out, const struct fp2 matrix[4][4],
                        const struct theta_point *p, bool whole)
{
    struct fp2 row[4];
    struct fp2 product;

    for (size_t i = 0; i < 4; i++) {
        fp2_mul(&row[i], &p->x, &matrix[i][0]);
        fp2_mul(&product, &p->y, &matrix[i][1]);
        fp2_add(&row[i], &row[i], &product);
        fp2_mul(&product, &p->z, &matrix[i][2]);
        fp2_add(&row[i], &row[i], &product);
        if (whole) {
            fp2_mul(&product, &p->t, &matrix[i][3]);
            fp2_add(&row[i], &row[i], &product);
        }
    }
    out->x = row[0];
    out->y = row[1];
    out->z = row[2];
    out->t = row[3];
}

// The theta coordinates of two points, one on either curve (algorithm
// 4.121).
static void theta_of_pair(struct theta_point *out, const struct fp2 matrix[4][4],
                          const struct curve_point *first, const struct curve_point *second)
{
    struct theta_point products;

    fp2_mul(&products.x, &first->x, &second->x);
    fp2_mul(&products.y, &first->x, &second->z);
    fp2_mul(&products.z, &second->x, &first->z);
    fp2_mul(&products.t, &first->z, &second->z);
    theta_apply(out, matrix, &products, true);
}

// The surface that the first step leads to, from the transforms of the
// squares of its two points of order eight in theta coordinates. Returns
// false where their numbers are not those of a kernel that leads from
// the product to a surface that is none: the last coordinate of either
// is zero for such a kernel, and of the others those that are divided by
// are not.
static bool theta_glue_null(struct theta_gluing *gluing, const struct theta_point *a,
                            const struct theta_point *b)
{
    struct theta_point inv_dual;

    if (!fp2_is_zero(&a->t) || !fp2_is_zero(&b->t)) {
        return false;
    }
    if (fp2_is_zero(&a->x) || fp2_is_zero(&b->x) || fp2_is_zero(&a->y) || fp2_is_zero(&b->z) ||
        fp2_is_zero(&a->z)) {
        return false;
    }
    fp2_mul(&gluing->codomain.x, &a->x, &b->x);
    fp2_mul(&gluing->codomain.y, &a->y, &b->x);
    fp2_mul(&gluing->codomain.z, &a->x, &b->z);
    fp2_set(&gluing->codomain.t, 0);
    fp2_mul(&inv_dual.x, &a->y, &b->z);
    inv_dual.y = gluing->codomain.z;
    inv_dual.z = gluing->codomain.y;
    // The images of the two points have the forms x : x : z : z and
    // x : y : x : y.
    fp2_mul(&gluing->inverses[0].x, &a->z, &inv_dual.z);
    fp2_mul(&gluing->inverses[0].z, &a->x, &inv_dual.x);
    gluing->inverses[0].y = gluing->inverses[0].x;
    gluing->inverses[0].t = gluing->inverses[0].z;
    fp2_mul(&gluing->inverses[1].x, &b->y, &inv_dual.y);
    fp2_mul(&gluing->inverses[1].y, &b->x, &inv_dual.x);
    gluing->inverses[1].z = gluing->inverses[1].x;
    gluing->inverses[1].t = gluing->inverses[1].y;
    theta_hadamard(&gluing->codomain, &gluing->codomain);
    return true;
}

// The first step from the two points of order eight over its kernel,
// each a point on either curve (algorithm 4.122). Returns false where the
// points are not of that order, or are not two of them on a curve, and
// where they are no kernel of a gluing.
static bool theta_glue(struct theta_gluing *gluing, const struct curve *curves[static 2],
                       const struct curve_point *first[static 2],
                       const struct curve_point *second[static 2])
{
    struct curve_point first_four[2];
    struct curve_point second_four[2];
    struct curve_point first_two;
    struct curve_point second_two;
    struct theta_point a;
    struct theta_point b;

    for (size_t i = 0; i < 2; i++) {
        curve_double(&first_four[i], first[i], curves[i]);
        curve_double(&second_four[i], second[i], curves[i]);
        curve_double(&first_two, &first_four[i], curves[i]);
        curve_double(&second_two, &second_four[i], curves[i]);
        if (!curve_order_two(&first_two, curves[i]) || !curve_order_two(&second_two, curves[i]) ||
            curve_equal(&first_two, &second_two)) {
            return false;
        }
    }
    if (!theta_matrix(gluing->matrix, first_four, second_four)) {
        return false;
    }
    theta_of_pair(&a, gluing->matrix, first[0], first[1]);
    theta_of_pair(&b, gluing->matrix, second[0], second[1]);
    theta_squared(&a, &a);
    theta_squared(&b, &b);
    return theta_glue_null(gluing, &a, &b);
}

// Three numbers of two points of a curve and their difference, from
// which the first step is computed on a sum of points without a root
// (algorithm 4.107).
static void theta_barycentric(struct fp2 numbers[static 3], const struct curve_point *p,
                              const struct curve_point *q, const struct curve_point *pq)
{
    struct fp2 t0;
    struct fp2 t1;
    struct fp2 t2;
    struct fp2 t3;

    fp2_add(&t0, &p->x, &p->z);
    fp2_sub(&t1, &p->x, &p->z);
    fp2_add(&t2, &q->x, &q->z);
    fp2_sub(&t3, &q->x, &q->z);
    fp2_mul(&t0, &t0, &t3);
    fp2_mul(&t1, &t1, &t2);
    fp2_add(&t2, &t1, &t0);
    fp2_sub(&t3, &t1, &t0);
    fp2_mul(&t0, &pq->z, &t2);
    fp2_sqr(&t0, &t0);
    fp2_mul(&t1, &t3, &pq->x);
    fp2_mul(&t2, &t3, &pq->z);
    fp2_sqr(&t3, &t1);
    fp2_add(&numbers[0], &t3, &t0);
    fp2_sub(&numbers[1], &t3, &t0);
    fp2_mul(&numbers[2], &t1, &t2);
    fp2_add(&numbers[2], &numbers[2], &numbers[2]);
}

// A point carried through the first step, from the numbers of its two
// parts with a point whose image is known and inverted (algorithm
// 4.123).
static void theta_glued(struct theta_point *image, const struct theta_gluing *gluing,
                        const struct fp2 first[static 3], const struct fp2 second[static 3],
                        const struct theta_point *inverse, bool dual)
{
    struct theta_point a;
    struct theta_point b;
    struct fp2 other;

    // Two points of four numbers, of which the second has no last.
    fp2_mul(&a.x, &first[0], &second[0]);
    fp2_mul(&other, &first[1], &second[1]);
    fp2_add(&a.x, &a.x, &other);
    fp2_mul(&a.y, &first[0], &second[2]);
    fp2_mul(&a.z, &first[2], &second[0]);
    fp2_mul(&a.t, &first[2], &second[2]);
    fp2_add(&b.x, &first[0], &first[1]);
    fp2_add(&other, &second[0], &second[1]);
    fp2_mul(&b.x, &b.x, &other);
    fp2_sub(&b.x, &b.x, &a.x);
    fp2_mul(&b.y, &first[1], &second[2]);
    fp2_mul(&b.z, &first[2], &second[1]);
    theta_apply(&a, gluing->matrix, &a, true);
    theta_apply(&b, gluing->matrix, &b, false);
    theta_squares(&a, &a);
    theta_squares(&b, &b);
    fp2_sub(&a.x, &a.x, &b.x);
    fp2_sub(&a.y, &a.y, &b.y);
    fp2_sub(&a.z, &a.z, &b.z);
    fp2_sub(&a.t, &a.t, &b.t);
    theta_hadamard(&a, &a);
    theta_products(image, &a, inverse);
    if (!dual) {
        theta_hadamard(image, image);
    }
}

// So many turns of a ladder for a point P with Z of one: of [k]P and
// [k - 1]P it makes [2k]P and [2k - 1]P at each (algorithm 4.90). A turn
// doubles the first and adds the two, as algorithm 4.86 does without its
// last product, which is by the Z of the difference.
static void theta_ladder(struct curve_point pair[static 2], const struct fp2 *x, size_t turns,
                         const struct curve *curve)
{
    for (size_t i = 0; i < turns; i++) {
        struct curve_point doubled;
        struct curve_point added;
        struct fp2 t0;
        struct fp2 t1;
        struct fp2 t2;

        fp2_add(&t0, &pair[0].x, &pair[0].z);
        fp2_sub(&t1, &pair[0].x, &pair[0].z);
        fp2_sqr(&doubled.x, &t0);
        fp2_sub(&t2, &pair[1].x, &pair[1].z);
        fp2_add(&added.x, &pair[1].x, &pair[1].z);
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
        fp2_mul(&added.z, &added.z, x);
        pair[0] = doubled;
        pair[1] = added;
    }
}

// The images of the two points of the kernel under the first step, at a
// level: from the ladders of that level, or for the top from those of
// the lowest, whose points lie over the kernel.
static void theta_glued_level(struct theta_point images[static 2],
                              const struct theta_gluing *gluing,
                              const struct curve_point ladders[static 4][2],
                              const struct fp2 base[static 4],
                              const struct theta_point inverses[static 2], bool dual)
{
    struct fp2 numbers[4][3];
    struct curve_point top;

    fp2_set(&top.z, 1);
    for (size_t s = 0; s < 4; s++) {
        top.x = base[s];
        theta_barycentric(numbers[s], &ladders[s][0], &top, &ladders[s][1]);
    }
    theta_glued(&images[0], gluing, numbers[0], numbers[1], &inverses[0], dual);
    theta_glued(&images[1], gluing, numbers[2], numbers[3], &inverses[1], dual);
}

// The first curve of the product that a chain arrives at, from the
// neutral point of its last surface (algorithm 4.128). Returns false
// where that surface is no product of two curves.
static bool theta_split(struct curve *codomain, const struct theta_structure *structure)
{
    struct theta_point null;
    struct theta_point product;
    struct fp2 left;
    struct fp2 right;

    theta_dual_null(&null, structure);
    fp2_add(&product.x, &null.x, &null.z);
    fp2_add(&product.y, &null.y, &null.t);
    fp2_sub(&product.z, &null.y, &null.t);
    fp2_sub(&product.t, &null.x, &null.z);
    if (fp2_is_zero(&product.x) || fp2_is_zero(&product.y) || fp2_is_zero(&product.z) ||
        fp2_is_zero(&product.t)) {
        return false;
    }
    // The neutral point of a product is the product of two: of the
    // numbers x : z of the first curve and x : y of the second.
    fp2_mul(&left, &product.x, &product.t);
    fp2_mul(&right, &product.y, &product.z);
    if (!fp2_equal(&left, &right)) {
        return false;
    }
    // Those of the second curve are of no curve where their fourth
    // powers are equal; those of the first are looked at where its
    // coefficient is made of them.
    fp2_sqr(&left, &product.x);
    fp2_sqr(&left, &left);
    fp2_sqr(&right, &product.y);
    fp2_sqr(&right, &right);
    if (fp2_equal(&left, &right)) {
        return false;
    }
    return curve_from_theta(codomain, &product.x, &product.z);
}

// The steps of a chain, up to the surface that the last leads to, which
// is left in the memory that the chain works in.
static bool theta_steps(struct theta_work *work, const struct curve *first,
                        const struct curve *second, const struct curve_point kernel[static 4],
                        size_t length)
{
    const struct curve *curves[4] = {first, second, first, second};
    const struct curve_point *eights[4];
    struct theta_structure *structure = &work->structure;
    struct curve_point (*pairs)[2] = work->pairs;
    size_t left[THETA_KEPT];
    size_t count = 0;

    assert(length >= 2 && length <= THETA_LENGTH);
    // The x of the four points, by one inversion.
    for (size_t s = 0; s < 4; s++) {
        work->base[s] = kernel[s].z;
    }
    fp2_inv_many(work->base, 4);
    for (size_t s = 0; s < 4; s++) {
        fp2_mul(&work->base[s], &work->base[s], &kernel[s].x);
        pairs[s][0].x = work->base[s];
        fp2_set(&pairs[s][0].z, 1);
        fp2_set(&pairs[s][1].x, 1);
        fp2_set(&pairs[s][1].z, 0);
    }

    // Down to the points of order eight over the kernel of the first
    // step, by ladders: half of what is left at a time, and near the end
    // the rest at once, where the first step costs more than the
    // doublings that follow it. Each level is kept for its images.
    left[0] = length;
    while (left[count] != 1) {
        const size_t turns = left[count] >= 16 ? left[count] / 2 : left[count] - 1;

        for (size_t s = 0; s < 4; s++) {
            theta_ladder(pairs[s], &work->base[s], turns, curves[s]);
            work->ladder[count][s][0] = pairs[s][0];
            work->ladder[count][s][1] = pairs[s][1];
        }
        left[count + 1] = left[count] - turns;
        count++;
    }
    for (size_t s = 0; s < 4; s++) {
        eights[s] = &pairs[s][0];
    }
    if (!theta_glue(&work->gluing, curves, &eights[0], &eights[2])) {
        return false;
    }

    // The images of the kernel's own points come of the lowest ladders,
    // with the points of order eight for those whose image is known; the
    // images of the levels between come of their ladders, with the
    // kernel's points for those.
    theta_glued_level(work->kernel[0], &work->gluing, pairs, work->base, work->gluing.inverses,
                      true);
    left[0]--;
    for (size_t k = 0; k < 2; k++) {
        theta_inverse(&work->inverses[k], &work->kernel[0][k]);
        theta_hadamard(&work->kernel[0][k], &work->kernel[0][k]);
    }
    for (size_t level = 1; level < count; level++) {
        theta_glued_level(work->kernel[level], &work->gluing, work->ladder[level - 1], work->base,
                          work->inverses, false);
        left[level]--;
    }

    // The steps that follow, each from the lowest level that is kept: it
    // is reached by doublings, half of what is left at a time, and the
    // levels above it are carried through the step.
    theta_inverse(&structure->inv_dual, &work->gluing.codomain);
    theta_squared(&structure->inv_squared, &work->gluing.codomain);
    theta_inverse(&structure->inv_squared, &structure->inv_squared);
    structure->doubles = true;
    for (size_t step = 1; step < length; step++) {
        const bool dual = step != 1;

        while (left[count - 1] != 1) {
            const size_t doublings = left[count - 1] / 2;

            for (size_t k = 0; k < 2; k++) {
                work->kernel[count][k] = work->kernel[count - 1][k];
                for (size_t i = 0; i < doublings; i++) {
                    theta_double(&work->kernel[count][k], structure, &work->kernel[count][k]);
                }
            }
            left[count] = left[count - 1] - doublings;
            count++;
        }
        // The last step is not checked: what it leads to is looked at
        // as a whole.
        if (!theta_step(structure, &work->kernel[count - 1][0], &work->kernel[count - 1][1],
                        dual, step != length - 1)) {
            return false;
        }
        count--;
        for (size_t level = 0; level < count; level++) {
            for (size_t k = 0; k < 2; k++) {
                theta_image(&work->kernel[level][k], structure, dual);
            }
            left[level]--;
        }
    }
    return true;
}

bool theta_chain(struct curve *codomain, struct theta_work *work, const struct curve *first,
                 const struct curve *second, const struct curve_point kernel[static 4],
                 size_t length)
{
    return theta_steps(work, first, second, kernel, length) &&
           theta_split(codomain, &work->structure);
}
