# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit.

"""The mutants of FN-DSA for mutate.py: fndsa.c, changed mechanically, and
the lengths in fndsa.h."""

import mutate

# The Nehalem has no AVX2, so there a mutant is caught that runs the AVX2
# code without asking.
STAGES = [mutate.RELEASE, mutate.SANITIZERS, mutate.GENERIC, mutate.NEHALEM]
SUITES = "fndsa"

# One name put for another of its kind.
NAMES = {
    # The instructions of the AVX2 code: arithmetic.
    "_mm256_add_epi16": ["_mm256_sub_epi16"],
    "_mm256_sub_epi16": ["_mm256_add_epi16"],
    "_mm256_mullo_epi16": ["_mm256_mulhi_epi16"],
    "_mm256_mulhi_epi16": ["_mm256_mullo_epi16", "_mm256_mulhi_epu16"],
    # Shifts.
    "_mm256_srai_epi16": ["_mm256_srli_epi16"],
    "_mm256_srli_epi32": ["_mm256_srai_epi32", "_mm256_slli_epi32"],
    "_mm256_slli_epi32": ["_mm256_srli_epi32"],
    "_mm256_srli_epi64": ["_mm256_slli_epi64"],
    "_mm256_slli_epi64": ["_mm256_srli_epi64"],
    "_mm256_srli_si256": ["_mm256_slli_si256"],
    "_mm256_slli_si256": ["_mm256_srli_si256"],
    # Logic, and where the lanes go.
    "_mm256_or_si256": ["_mm256_and_si256", "_mm256_xor_si256"],
    "_mm256_blend_epi32": ["_mm256_blend_epi16"],
    "_mm256_blend_epi16": ["_mm256_blend_epi32"],
    "_mm256_cvtepu16_epi32": ["_mm256_cvtepi16_epi32", "_mm256_cvtepu16_epi64"],
    "_mm256_cvtepu16_epi64": ["_mm256_cvtepi16_epi64", "_mm256_cvtepu16_epi32"],
    "_mm_shufflelo_epi16": ["_mm_shufflehi_epi16"],
    "_mm_loadu_si128": ["_mm_loadu_si64"],
    "_mm_loadu_si64": ["_mm_loadu_si128"],
    # The parts of the transforms, tables and constants.
    "fndsa_ntt_portable": ["fndsa_ntt_inverse_portable"],
    "fndsa_ntt_inverse_portable": ["fndsa_ntt_portable"],
    "fndsa_ntt_avx2": ["fndsa_ntt_inverse_avx2", "fndsa_ntt_portable"],
    "fndsa_ntt_inverse_avx2": ["fndsa_ntt_avx2", "fndsa_ntt_inverse_portable"],
    "fndsa_pointwise_avx2": ["fndsa_pointwise_portable"],
    "fndsa_reduce_portable": ["fndsa_reduce_avx2"],
    "fndsa_reduce_avx2": ["fndsa_reduce_portable"],
    "fndsa_barrett": ["fndsa_canonical"],
    "fndsa_canonical": ["fndsa_barrett"],
    "fndsa_portable": ["fndsa_avx2"],
    "fndsa_avx2": ["fndsa_portable"],
    "FNDSA_UNSCALE": ["FNDSA_UNSCALE_ZETA"],
    "FNDSA_UNSCALE_ZETA": ["FNDSA_UNSCALE"],
    "FNDSA_KEY_HEADER": ["FNDSA_SIGNATURE_HEADER"],
    "FNDSA_SIGNATURE_HEADER": ["FNDSA_KEY_HEADER"],
    "FNDSA_S2_BYTES": ["FNDSA_S2_BITS"],
    "FNDSA_S2_BITS": ["FNDSA_S2_BYTES"],
    "FNDSA_S2_AT": ["FNDSA_NONCE_BYTES"],
    "FNDSA_NONCE_BYTES": ["FNDSA_S2_AT"],
    "FNDSA_REGISTERS": ["FNDSA_N"],
    "FNDSA_Q": ["FNDSA_QINV"],
    "FNDSA_BARRETT": ["FNDSA_Q"],
    "FNDSA_BOUND": ["FNDSA_LARGEST"],
    "unscale": ["unscale_zeta"],
    "unscale_zeta": ["unscale"],
    "zeta": ["zeta_qinv"],
    "zeta_qinv": ["zeta"],
    "b_qinv": ["b"],
    # The functions of a back end, as they are called.
    "ntt": ["ntt_inverse"],
    "ntt_inverse": ["ntt"],
    # Hashes.
    "shake256_init": ["shake128_init"],
    # Variables that stand side by side.
    "a": ["b"],
    "b": ["a", "t"],
    "t": ["b"],
    "h": ["s2"],
    "s2": ["h", "product"],
    "product": ["s2"],
    "c": ["h"],
    "f": ["g"],
    "g": ["f"],
    "first": ["size"],
    "size": ["first"],
    "s1": ["residue"],
    "residue": ["s1"],
    "pk": ["sig"],
    "msg": ["sig"],
    "true": ["false"],
    "false": ["true"],
}

# The mutants that are expected to pass, with the reason for each.
SIGN = "the number is shifted as an int, and every bit of it from bit %d on is its sign: %s"
NEAREST = "it is at most 6145 in size"
ELSEWHERE = ("the reductions stand at other layers, with no more layers between two of them "
             "than before, and the last one of the transform is where it was; a reduction "
             "leaves the one number of a residue that is nearest to zero for every number "
             "below 30722 in size, so the numbers behind the last one are the same")
PARITY = "the count is odd and even in turn either way"
DISJOINT = "the two have no bit in common, so either operation puts them together"
SECOND = ("the places that differ are those of the second numbers of the pairs, where the "
          "zetas are zero, so the products there are zero either way and nothing else of "
          "these places is used")
NO_FACTOR = ("the places that differ are those of the second numbers of the pairs, where the "
             "number that the zeta is multiplied with is zero")
PARAMETER = "the name of a parameter in a declaration"
EQUIVALENT = [
    # Shifts that bring a sign down.
    ("return (int16_t)(nearest + (FNDSA_Q & nearest >> 15));", "15 -> 16", SIGN % (13, NEAREST)),
    ("return (int16_t)(nearest + (FNDSA_Q & nearest >> 15));", "15 -> 14", SIGN % (13, NEAREST)),
    # Reductions at other layers.
    ("layer = 0;", "0 -> 1", ELSEWHERE, "fndsa_ntt_portable(", 2),
    ("if (layer == 3) {", "== -> !=", ELSEWHERE),
    ("if (layer == 3) {", "if (true)", ELSEWHERE),
    ("if (layer % 2 == 0) {", "2 -> 1", ELSEWHERE),
    ("if (layer % 2 == 0) {", "if (true)", ELSEWHERE),
    ("layer++;", "++ -> --", PARITY, "fndsa_ntt_inverse_portable("),
    ("layer++;", "++ -> --", PARITY, "fndsa_ntt_inverse_avx2("),
    ("layer++;", "removed", ELSEWHERE, "fndsa_ntt_inverse_portable("),
    ("layer++;", "removed", ELSEWHERE, "fndsa_ntt_inverse_avx2("),
    ("if (len == FNDSA_REGISTERS / 16) {", "16 -> 15", "64 / 15 is 4, as 64 / 16 is"),
    ("if (len == FNDSA_REGISTERS / 16) {", "== -> !=", ELSEWHERE),
    ("if (len == FNDSA_REGISTERS / 16) {", "if (true)", ELSEWHERE),
    # Bounds that are met at the same turn.
    ("for (size_t len = 1; len < FNDSA_N / 2; len *= 2) {", "2 -> 3 #1",
     "the lengths are powers of two, and 256 is the last one within either bound"),
    ("for (size_t len = 1; len < FNDSA_REGISTERS / 2; len *= 2) {", "2 -> 3 #1",
     "the lengths are powers of two, and 16 is the last one within either bound"),
    # A sum that both halves of a register hold.
    ("x = _mm256_permute2x128_si256(_mm256_add_epi16(x, b), product, 0x20);", "0x20 -> 0x21",
     "b is x with its halves exchanged, so both halves of the sum are the same"),
    # Bits that are not read.
    ("uint64_t bits = 0;", "0 -> 1",
     "seven bytes are shifted in behind it, and their 56 bits are all that is read"),
    ("if (first >= 128 && size == 0) {", "128 -> 127",
     "a size of zero has its low seven bits zero, so `first` is 0 or 128 there"),
    ("if (bit % 8 != 0 && (in[bit / 8] & 0xff >> bit % 8) != 0) {", "0xff -> 0xfe",
     "the shift is by one bit at least, which drops the bit that differs"),
    # Bits put together.
    ("bits = bits << 8 | in[at];", "| -> ^", DISJOINT),
    ("const unsigned two = (unsigned)in[bit / 8] << 8 | in[bit / 8 + 1];", "| -> ^", DISJOINT),
    ("const int32_t t = squeezed[at] << 8 | squeezed[at + 1];", "| -> ^", DISJOINT),
    ("zeta = _mm256_or_si256(zeta, _mm256_slli_epi32(zeta, 16));",
     "_mm256_or_si256 -> _mm256_xor_si256", DISJOINT),
    # Places of a register whose numbers are not used.
    ("t = fndsa_multiply_avx2(_mm256_srli_epi32(x, 16), zeta, _mm256_mullo_epi16(zeta, qinv));",
     "_mm256_srli_epi32 -> _mm256_srai_epi32", SECOND),
    ("b = _mm256_srli_epi32(x, 16);", "_mm256_srli_epi32 -> _mm256_srai_epi32", SECOND),
    ("zeta = _mm256_cvtepu16_epi32(", "_mm256_cvtepu16_epi32 -> _mm256_cvtepi16_epi32",
     NO_FACTOR),
    # The same numbers by other code.
    ("fndsa_reduce_avx2(f);", "fndsa_reduce_avx2 -> fndsa_reduce_portable",
     "the portable code leaves the same numbers"),
    ("const int32_t residue = fndsa_canonical((int16_t)(c.c[j] - product.c[j]));",
     "fndsa_canonical -> fndsa_barrett",
     "the difference is between -8444 and 20732, where the number of a residue that is "
     "nearest to zero is from -6144 to 6144, and the next line leaves such a number as it is"),
    # Names in a declaration.
    ("void (*ntt)(struct fndsa_poly *f);", "f -> g", PARAMETER),
    ("void (*ntt_inverse)(struct fndsa_poly *f);", "f -> g", PARAMETER),
]

mutate.mechanical("crypto/fndsa.c", STAGES, SUITES, NAMES, EQUIVALENT)

# The lengths of the interface.
HEADER = mutate.Region("crypto/fndsa.h")
for name, value in (("FNDSA_PUBLIC_KEY_BYTES", 1793), ("FNDSA_SIGNATURE_BYTES", 1280)):
    for other in (value + 1, value - 1):
        mutate.add("fndsa.h: %s = %d" % (name, other), "crypto/fndsa.h",
                   HEADER.sub("%s = %d," % (name, value), "%s = %d," % (name, other)), STAGES,
                   SUITES)

# A polynomial that is not aligned for the instructions that load it.
SOURCE = mutate.Region("crypto/fndsa.c")
mutate.add("struct fndsa_poly: aligned to 16 bytes", "crypto/fndsa.c",
           SOURCE.sub("alignas(32) int16_t c[FNDSA_N];", "alignas(16) int16_t c[FNDSA_N];"),
           STAGES, SUITES)
