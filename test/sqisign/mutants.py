# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit.

"""The mutants of SQIsign's verification for mutate.py: verify.c and
sqisign.c, changed mechanically, and the numbers in sqisign.h."""

import mutate

STAGES = [mutate.RELEASE, mutate.SANITIZERS, mutate.GENERIC]
SUITES = "sqisign"

# One name put for another of its kind.
NAMES = {
    "VERIFY_CHALLENGE": ["VERIFY_RESPONSE"],
    "VERIFY_RESPONSE": ["VERIFY_CHALLENGE"],
    "VERIFY_CHALLENGE_BYTES": ["VERIFY_NUMBER_BYTES"],
    "VERIFY_NUMBER_BYTES": ["VERIFY_CHALLENGE_BYTES"],
    "VERIFY_AT_MATRIX": ["VERIFY_AT_CHALLENGE"],
    "VERIFY_AT_CHALLENGE": ["VERIFY_AT_MATRIX", "VERIFY_AT_HINTS"],
    "VERIFY_AT_HINTS": ["VERIFY_AT_CHALLENGE"],
    "SQISIGN_PUBLIC_BYTES": ["FP2_BYTES"],
    "FP2_BYTES": ["SQISIGN_PUBLIC_BYTES"],
    "of_key": ["auxiliary", "challenged"],
    "auxiliary": ["of_key", "challenged"],
    "challenged": ["of_key", "auxiliary", "committed"],
    "committed": ["challenged"],
    "key": ["signature"],
    "signature": ["key"],
    "high": ["below"],
    "below": ["high"],
    "p": ["q"],
    "q": ["p"],
    "curve_ladder": ["curve_combine"],
    "true": ["false"],
    "false": ["true"],
}

# The mutants that are expected to pass, with the reason for each.
SAME = "401 by 63, by 64 and by 65 is six"
EQUIVALENT = [
    ("uint8_t whole[8 * CURVE_SCALAR_LIMBS] = {0};", "8 -> 9", "a larger array"),
    ("uint8_t whole[8 * CURVE_SCALAR_LIMBS] = {0};", "0 -> 1",
     "the first byte, which the bytes of the number are written over"),
    ("uint64_t numbers[4][CURVE_SCALAR_LIMBS];", "4 -> 5", "a larger array"),
    ("high = numbers[k][TOP / 64] >> TOP % 64;", "64 -> 65 #1", SAME),
    ("high = numbers[k][TOP / 64] >> TOP % 64;", "64 -> 63 #1", SAME),
    ("for (size_t i = 0; i < TOP / 64; i++) {", "64 -> 65", SAME),
    ("for (size_t i = 0; i < TOP / 64; i++) {", "64 -> 63", SAME),
    ("below |= numbers[k][TOP / 64] & ((UINT64_C(1) << TOP % 64) - 1);", "64 -> 65 #1", SAME),
    ("below |= numbers[k][TOP / 64] & ((UINT64_C(1) << TOP % 64) - 1);", "64 -> 63 #1", SAME),
    ("if (!curve_ladder(&point, challenge, VERIFY_CHALLENGE, &work->basis, &of_key) ||",
     "VERIFY_CHALLENGE -> VERIFY_RESPONSE",
     "turns of the ladder for bits above the challenge, which are zero"),
]

mutate.mechanical("sqisign/verify/verify.c", STAGES, SUITES, NAMES, EQUIVALENT)
mutate.mechanical("sqisign/sqisign.c", STAGES, SUITES, NAMES, [])

# The numbers of the interface.
HEADER = mutate.Region("sqisign/sqisign.h")
for name, value in (("SQISIGN_PUBLIC_BYTES", "169"), ("SQISIGN_SIGNATURE_BYTES", "406"),
                    ("SQISIGN_WORK_BYTES", "45416")):
    for other in (int(value) + 1, int(value) - 1):
        mutate.add("sqisign.h: %s = %d" % (name, other), "sqisign/sqisign.h",
                   HEADER.sub("%s = %s," % (name, value), "%s = %d," % (name, other)), STAGES,
                   SUITES)
