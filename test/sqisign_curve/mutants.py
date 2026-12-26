# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit.

"""The mutants of SQIsign's curves for mutate.py: curve.c, changed
mechanically, and the numbers in curve.h."""

import mutate

STAGES = [mutate.RELEASE, mutate.SANITIZERS, mutate.GENERIC]
SUITES = "sqisign_curve"

# One name put for another of its kind.
NAMES = {
    "fp2_add": ["fp2_sub"],
    "fp2_sub": ["fp2_add"],
    "fp2_mul": ["fp2_add"],
    "fp2_sqr": ["fp2_neg"],
    "x": ["z"],
    "z": ["x"],
    "p": ["q"],
    "q": ["p", "pq"],
    "pq": ["q"],
    "a": ["a24"],
    "a24": ["a", "c24"],
    "c24": ["a24"],
    "sum": ["difference"],
    "difference": ["sum", "x1"],
    "t0": ["t1"],
    "t1": ["t0", "t2"],
    "t2": ["t3"],
    "t3": ["t2"],
    "s0": ["s1"],
    "s1": ["s0"],
    "x0": ["x1"],
    "x1": ["x0"],
    "low": ["high"],
    "high": ["low"],
    "plus": ["minus"],
    "minus": ["plus"],
    "bxx": ["bzz"],
    "bxz": ["bxx"],
    "bzz": ["bxz"],
    "doubled": ["added"],
    "added": ["doubled"],
    "curve_first_p": ["curve_first_q"],
    "curve_first_q": ["curve_first_p"],
    "curve_basis_multiple": ["curve_basis_quotient"],
    "curve_basis_quotient": ["curve_basis_multiple"],
    "CURVE_TORSION": ["CURVE_COFACTOR"],
    "CURVE_COFACTOR": ["CURVE_COFACTOR_BITS"],
    "CURVE_COFACTOR_BITS": ["CURVE_COFACTOR"],
    "CURVE_SCALAR_LIMBS": ["CURVE_COFACTOR_BITS"],
}

# The mutants that are expected to pass, with the reason for each.
ABOVE = "the limb holds seventeen, and the bits above it that are read are zero"
LARGER = "a larger array"
TURN = ("one more turn, which computes from the last point a curve that nothing reads, and has "
        "no point to carry")
EVEN = ("the multiplication that follows takes an even number as well and gives the same "
        "point: the loop saves its turns")
EQUIVALENT = [
    ("CURVE_COFACTOR_BITS = 5,", "5 -> 6", ABOVE),
    ("curve_multiply(p, &cofactor, CURVE_COFACTOR_BITS, p, curve);",
     "CURVE_COFACTOR_BITS -> CURVE_COFACTOR", ABOVE),
    ("CURVE_KEPT = 10,", "10 -> 11", LARGER),
    ("struct fp2 tops[3];", "3 -> 4", LARGER),
    ("struct fp2 bottoms[3];", "3 -> 4", LARGER),
    ("struct fp2 list[6];", "6 -> 7", LARGER),
    ("fp2_set(&low.x, 1);", "1 -> 2",
     "the point at infinity, which every X with a Z of zero is"),
    ("a[i] = (a[i] >> 1) + (a[i + 1] << 63);", "+ -> - #1",
     "what comes in is the highest bit of the limb, over a number below it: to take 2^63 from "
     "that is to add it, in 64 bits"),
    (": low >= bits ? 0 : (UINT64_C(1) << (bits - low)) - 1;", ">= -> >",
     "where the two are equal, the form that follows gives a mask of no bits as well"),
    ("while ((s1[0] & 1) == 0) {", "& -> |", EVEN),
    ("while ((s1[0] & 1) == 0) {", "while (false)", EVEN),
    ("if (!curve_number_zero(s1)) {", "if (true)",
     "one times a point is the point, and with a coordinate of zero it stays one that has"),
    ("for (size_t i = 1; i < count; i++) {", "1 -> 0",
     "the first of a list is not less than itself"),
    ("if (fp2_is_zero(&bottoms[0])) {", "0 -> 1",
     "the inverses are zero all together, or none is"),
    ("assert(length >= 4 && length % 2 == 0 && length <= CURVE_TORSION);", "4 -> 3",
     "three is odd, which the term that follows refuses"),
    ("for (size_t step = 0; step + 1 < length / 2; step++) {", "1 -> 0", TURN),
    ("for (size_t step = 0; step + 1 < length / 2; step++) {", "< -> <=", TURN),
    ("const size_t doublings = left[top] / 4 * 2;", "4 -> 3",
     "another split of the doublings, by which the same points are reached"),
    ("for (size_t i = 0; i < top; i++) {", "< -> <=",
     "carries the point of the kernel as well, which is dropped"),
]

mutate.mechanical("sqisign/curve/curve.c", STAGES, SUITES, NAMES, EQUIVALENT)

# The numbers of the interface.
HEADER = mutate.Region("sqisign/curve/curve.h")
for name, value in (("CURVE_TORSION", "664"), ("CURVE_SCALAR_LIMBS", "7")):
    for other in (int(value) + 1, int(value) - 1):
        mutate.add("curve.h: %s = %d" % (name, other), "sqisign/curve/curve.h",
                   HEADER.sub("%s = %s," % (name, value), "%s = %d," % (name, other)), STAGES,
                   SUITES)
