# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit.

"""The mutants of SQIsign's fields for mutate.py: field.c, changed
mechanically, and the numbers in field.h."""

import mutate

STAGES = [mutate.RELEASE, mutate.SANITIZERS, mutate.GENERIC]
SUITES = "sqisign_field"

# One name put for another of its kind.
NAMES = {
    "FP_LIMBS": ["FP_HIGH"],
    "FP_HIGH": ["FP_LIMBS"],
    "FP_WIDE": ["FP_LIMBS"],
    "FP_FOLD": ["FP_TOP"],
    "FP_TOP": ["FP_FOLD"],
    "FP_BYTES": ["FP2_BYTES"],
    "fp_add": ["fp_sub"],
    "fp_sub": ["fp_add"],
    "fp_mul": ["fp_add"],
    "fp_sqr": ["fp_neg"],
    "fp_equal": ["fp_is_zero"],
    "carry": ["borrow", "over"],
    "borrow": ["carry"],
    "over": ["carry"],
    "re": ["im"],
    "im": ["re"],
    "a": ["b"],
    "b": ["a"],
    "one": ["other"],
    "other": ["one"],
    "sum": ["difference"],
    "difference": ["sum"],
    "sum_a": ["sum_b"],
    "sum_b": ["sum_a"],
    "load64_le": ["load32_le"],
    "store64_le": ["store64_be"],
    "store32_le": ["store32_be"],
}

# The mutants that are expected to pass, with the reason for each.
BORROW = "a difference below zero has every bit from the 64th on set"
LAST = ("the last limb has none above it: the turn that is added multiplies nothing and writes "
        "the zero that is there")
EQUIVALENT = [
    ("FP_WIDE = 2 * FP_LIMBS,", "2 -> 3",
     "a larger array, of which the limbs that are added hold zero"),
    ("typedef unsigned _BitInt(128) fp_wide;", "128 -> 129",
     "a wider number, where no sum reaches the bit that it adds"),
    ("borrow = (uint64_t)(difference >> 64) & 1;", "64 -> 65", BORROW),
    ("borrow = (uint64_t)(left >> 64) & 1;", "64 -> 65", BORROW),
    ("struct fp ones[10];", "10 -> 11", "a larger array"),
    ("for (size_t i = 0; i < FP_HIGH; i++) {", "FP_HIGH -> FP_LIMBS", LAST, "fp_sqr"),
    ("for (size_t i = 0; i < FP_HIGH; i++) {", "< -> <=", LAST, "fp_sqr"),
    ("half->limb[i] = (a->limb[i] >> 1) + (a->limb[i + 1] << 63);", "+ -> - #1",
     "what comes in is the highest bit of the limb, over a number below it: to take 2^63 from "
     "that is to add it, in 64 bits"),
    ("for (size_t i = 0; i < FP_WIDE; i++) {", "0 -> 1",
     "the lowest limb holds no product of two different limbs, and twice nothing is nothing"),
]

mutate.mechanical("sqisign/field.c", STAGES, SUITES, NAMES, EQUIVALENT)

# The numbers of the interface.
HEADER = mutate.Region("sqisign/field.h")
for name, value in (("FP_LIMBS", "11"), ("FP_BYTES", "84")):
    for other in (int(value) + 1, int(value) - 1):
        mutate.add("field.h: %s = %d" % (name, other), "sqisign/field.h",
                   HEADER.sub("%s = %s," % (name, value), "%s = %d," % (name, other)), STAGES,
                   SUITES)
