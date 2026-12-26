# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit.

"""The mutants of SQIsign's isogenies in dimension two for mutate.py:
theta.c, changed mechanically, and the numbers in theta.h."""

import mutate

STAGES = [mutate.RELEASE, mutate.SANITIZERS, mutate.GENERIC]
SUITES = "sqisign_theta"

# One name put for another of its kind.
NAMES = {
    "fp2_add": ["fp2_sub"],
    "fp2_sub": ["fp2_add"],
    "fp2_mul": ["fp2_add"],
    "fp2_sqr": ["fp2_neg"],
    "fp2_neg": ["fp2_sqr"],
    "x": ["y"],
    "y": ["z"],
    "z": ["t"],
    "t": ["x"],
    "a": ["b"],
    "b": ["a"],
    "p": ["q"],
    "q": ["p"],
    "g": ["h"],
    "h": ["g"],
    "t0": ["t1"],
    "t1": ["t2"],
    "t2": ["t3", "t1"],
    "t3": ["t0"],
    "t4": ["t3"],
    "xy": ["zt"],
    "xx": ["zz"],
    "zz": ["xx"],
    "zt": ["xy"],
    "first": ["second"],
    "second": ["first", "sum"],
    "sum": ["second"],
    "sum_p": ["difference_p", "sum_q"],
    "difference_p": ["sum_p", "difference_q"],
    "sum_q": ["difference_q", "sum_p"],
    "difference_q": ["sum_q", "difference_p"],
    "across": ["back"],
    "back": ["across"],
    "plus": ["minus"],
    "minus": ["plus"],
    "squares": ["twice"],
    "twice": ["squares"],
    "factor": ["product"],
    "doubled": ["added"],
    "added": ["doubled"],
    "inv_dual": ["inv_squared", "parts"],
    "inv_squared": ["inv_dual"],
    "parts": ["inv_dual"],
    "codomain": ["inv_dual"],
    "inverses": ["images"],
    "theta_hadamard": ["theta_squares"],
    "theta_squares": ["theta_hadamard"],
    "theta_squared": ["theta_squares", "theta_inverse"],
    "theta_inverse": ["theta_squared"],
    "theta_products": ["theta_squares"],
    "row": ["j"],
    "level": ["count"],
    "count": ["level"],
    "true": ["false"],
    "false": ["true"],
    "THETA_LADDERS": ["THETA_KEPT"],
    "THETA_KEPT": ["THETA_LADDERS"],
    "THETA_LENGTH": ["THETA_KEPT"],
}

# The mutants that are expected to pass, with the reason for each.
LARGER = "a larger array"
FIRST = "the first size of an array that a function takes is no part of its type"
ZERO = ("a neutral point with one coordinate of zero is refused by what follows, and one with "
        "the second and the last of zero by either of the two")
AGAIN = "the same inverses are computed again at every doubling"
EQUIVALENT = [
    ("struct fp2 first[3];", "3 -> 4", LARGER),
    ("struct fp2 second[3];", "3 -> 4", LARGER),
    ("struct fp2 sum[3];", "3 -> 4", LARGER),
    ("struct fp2 row[4];", "4 -> 5", LARGER),
    ("struct curve_point first_four[2];", "2 -> 3", LARGER),
    ("struct curve_point second_four[2];", "2 -> 3", LARGER),
    ("struct fp2 numbers[4][3];", "4 -> 5", LARGER),
    ("struct fp2 numbers[4][3];", "3 -> 4", LARGER),
    ("const struct curve *curves[4] = {first, second, first, second};", "4 -> 5", LARGER),
    ("const struct curve_point *eights[4];", "4 -> 5", LARGER),
    ("static bool theta_matrix(struct fp2 matrix[4][4], const struct curve_point first[static 2],",
     "4 -> 5 #1", FIRST),
    ("static bool theta_matrix(struct fp2 matrix[4][4], const struct curve_point first[static 2],",
     "4 -> 3 #1", FIRST),
    ("static void theta_apply(struct theta_point *out, const struct fp2 matrix[4][4],",
     "4 -> 5 #1", FIRST),
    ("static void theta_apply(struct theta_point *out, const struct fp2 matrix[4][4],",
     "4 -> 3 #1", FIRST),
    ("static void theta_of_pair(struct theta_point *out, const struct fp2 matrix[4][4],",
     "4 -> 5 #1", FIRST),
    ("static void theta_of_pair(struct theta_point *out, const struct fp2 matrix[4][4],",
     "4 -> 3 #1", FIRST),
    ("for (size_t j = 0; j < 2; j++) {", "2 -> 3",
     "a turn more writes an entry that the turns after it write again, the last of them in the "
     "row that follows", "theta_matrix", 1),
    ("for (size_t j = 0; j < 2; j++) {", "< -> <=",
     "a turn more writes an entry that the turns after it write again, the last of them in the "
     "row that follows", "theta_matrix", 1),
    ("for (size_t j = 0; j < 4; j += 2) {", "4 -> 3", "the turns are those of nothing and two"),
    ("structure->doubles = true;", "true -> false", AGAIN, "theta_double"),
    ("structure->doubles = true;", "removed", AGAIN, "theta_double"),
    ("return false;", "false -> true",
     "the points are a basis of the points of order four after what was looked at before: "
     "nothing comes here", "theta_glue(struct theta_gluing *gluing, const struct curve", 2),
    ("if (fp2_is_zero(&product.x) || fp2_is_zero(&product.y) || fp2_is_zero(&product.z) ||",
     "|| -> && #1", ZERO),
    ("if (fp2_is_zero(&product.x) || fp2_is_zero(&product.y) || fp2_is_zero(&product.z) ||",
     "|| -> && #2", ZERO),
    ("if (fp2_is_zero(&product.x) || fp2_is_zero(&product.y) || fp2_is_zero(&product.z) ||",
     "x -> y", ZERO),
    ("if (fp2_is_zero(&product.x) || fp2_is_zero(&product.y) || fp2_is_zero(&product.z) ||",
     "y -> z", ZERO),
    ("if (fp2_is_zero(&product.x) || fp2_is_zero(&product.y) || fp2_is_zero(&product.z) ||",
     "z -> t", ZERO),
    ("fp2_is_zero(&product.t)) {", "t -> x", ZERO),
    ("for (size_t level = 1; level < count; level++) {", "< -> <=",
     "an image more, of the lowest level, which nothing reads"),
    ("for (size_t level = 0; level < count; level++) {", "< -> <=",
     "carries the points of the step's kernel as well, which are dropped"),
]

mutate.mechanical("sqisign/theta/theta.c", STAGES, SUITES, NAMES, EQUIVALENT)

# The numbers of the interface.
HEADER = mutate.Region("sqisign/theta/theta.h")
for name, value in (("THETA_LENGTH", "400"), ("THETA_LADDERS", "6"), ("THETA_KEPT", "10")):
    for other in (int(value) + 1, int(value) - 1):
        mutate.add("theta.h: %s = %d" % (name, other), "sqisign/theta/theta.h",
                   HEADER.sub("%s = %s," % (name, value), "%s = %d," % (name, other)), STAGES,
                   SUITES)
