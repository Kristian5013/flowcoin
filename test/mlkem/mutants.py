# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit.

"""The mutants of ML-KEM for mutate.py: mlkem.c, changed mechanically, and
the lengths in mlkem.h."""

import mutate

# The Nehalem has no AVX2, so there a mutant is caught that runs the AVX2
# code without asking.
STAGES = [mutate.RELEASE, mutate.SANITIZERS, mutate.GENERIC, mutate.NEHALEM]
SUITES = "mlkem"

# One name put for another of its kind.
NAMES = {
    # The instructions of the AVX2 code: arithmetic.
    "_mm256_add_epi16": ["_mm256_sub_epi16"],
    "_mm256_sub_epi16": ["_mm256_add_epi16"],
    "_mm256_add_epi32": ["_mm256_sub_epi32"],
    "_mm256_sub_epi32": ["_mm256_add_epi32"],
    "_mm256_add_epi8": ["_mm256_sub_epi8"],
    "_mm256_sub_epi8": ["_mm256_add_epi8"],
    "_mm_add_epi8": ["_mm_sub_epi8"],
    "_mm256_mullo_epi16": ["_mm256_mulhi_epi16"],
    "_mm256_mulhi_epi16": ["_mm256_mullo_epi16", "_mm256_mulhi_epu16"],
    "_mm256_mulhi_epu16": ["_mm256_mulhi_epi16"],
    "_mm256_mulhrs_epi16": ["_mm256_mulhi_epi16"],
    "_mm256_madd_epi16": ["_mm256_mullo_epi16"],
    # Shifts.
    "_mm256_srai_epi16": ["_mm256_srli_epi16"],
    "_mm256_srli_epi16": ["_mm256_srai_epi16", "_mm256_slli_epi16"],
    "_mm256_slli_epi16": ["_mm256_srli_epi16"],
    "_mm256_srai_epi32": ["_mm256_srli_epi32"],
    "_mm256_slli_epi32": ["_mm256_srli_epi32"],
    "_mm256_srli_epi64": ["_mm256_slli_epi64"],
    "_mm256_slli_epi64": ["_mm256_srli_epi64"],
    "_mm256_sllv_epi32": ["_mm256_srlv_epi32"],
    "_mm256_srlv_epi32": ["_mm256_sllv_epi32"],
    "_mm256_bsrli_epi128": ["_mm256_bslli_epi128"],
    "_mm_bsrli_si128": ["_mm_bslli_si128"],
    "_mm_bslli_si128": ["_mm_bsrli_si128"],
    # Logic and comparisons.
    "_mm256_and_si256": ["_mm256_or_si256", "_mm256_andnot_si256"],
    "_mm256_or_si256": ["_mm256_and_si256", "_mm256_xor_si256"],
    "_mm_or_si128": ["_mm_and_si128", "_mm_xor_si128"],
    "_mm256_cmpgt_epi16": ["_mm256_cmpeq_epi16"],
    "_mm256_cmpeq_epi16": ["_mm256_cmpgt_epi16"],
    # Where the lanes go.
    "_mm256_unpacklo_epi64": ["_mm256_unpackhi_epi64"],
    "_mm256_unpackhi_epi64": ["_mm256_unpacklo_epi64"],
    "_mm256_unpacklo_epi32": ["_mm256_unpackhi_epi32"],
    "_mm256_unpackhi_epi32": ["_mm256_unpacklo_epi32"],
    "_mm256_unpacklo_epi8": ["_mm256_unpackhi_epi8"],
    "_mm256_unpackhi_epi8": ["_mm256_unpacklo_epi8"],
    "_mm_unpacklo_epi8": ["_mm_unpackhi_epi8"],
    "_mm256_packs_epi16": ["_mm256_packus_epi16"],
    "_mm256_packus_epi32": ["_mm256_packs_epi32"],
    "_mm256_cvtepi8_epi16": ["_mm256_cvtepu8_epi16"],
    "_mm256_cvtepu16_epi32": ["_mm256_cvtepi16_epi32"],
    "_mm_loadu_si128": ["_mm_loadl_epi64"],
    "_mm_loadl_epi64": ["_mm_loadu_si128"],
    "_mm_storeu_si128": ["_mm_storel_epi64"],
    "_mm_storel_epi64": ["_mm_storeu_si128"],
    # The parts of the AVX2 transforms.
    "mlkem_deal8_avx2": ["mlkem_deal4_avx2"],
    "mlkem_deal4_avx2": ["mlkem_deal8_avx2"],
    "mlkem_deal2_avx2": ["mlkem_undeal2_avx2"],
    "mlkem_undeal2_avx2": ["mlkem_deal2_avx2"],
    "mlkem_butterfly_avx2": ["mlkem_inverse_butterfly_avx2"],
    "mlkem_inverse_butterfly_avx2": ["mlkem_butterfly_avx2"],
    "order2": ["order4"],
    "order4": ["order8"],
    "order8": ["order2"],
    "zeta": ["zeta_qinv"],
    "zeta_qinv": ["zeta"],
    "unscale": ["unscale_zeta"],
    "unscale_zeta": ["unscale"],
    "unscale_qinv": ["unscale_zeta_qinv"],
    "unscale_zeta_qinv": ["unscale_qinv"],
    "r2": ["r2_qinv"],
    "r2_qinv": ["r2"],
    "b_qinv": ["b"],
    # Reductions, tables and constants.
    "mlkem_barrett": ["mlkem_canonical"],
    "mlkem_canonical": ["mlkem_barrett"],
    "mlkem_barrett_avx2": ["mlkem_canonical_avx2"],
    "mlkem_canonical_avx2": ["mlkem_barrett_avx2"],
    "mlkem_zetas": ["mlkem_gammas"],
    "mlkem_gammas": ["mlkem_zetas"],
    "MLKEM_UNSCALE": ["MLKEM_UNSCALE_ZETA"],
    "MLKEM_UNSCALE_ZETA": ["MLKEM_UNSCALE"],
    "MLKEM_COMPRESS_11": ["MLKEM_COMPRESS_5"],
    "MLKEM_COMPRESS_5": ["MLKEM_COMPRESS_11"],
    "MLKEM_DU": ["MLKEM_DV"],
    "MLKEM_DV": ["MLKEM_DU"],
    "MLKEM_U_BYTES": ["MLKEM_V_BYTES"],
    "MLKEM_V_BYTES": ["MLKEM_U_BYTES"],
    "MLKEM_T_BYTES": ["MLKEM_U_BYTES"],
    "MLKEM_DK_EK": ["MLKEM_DK_HASH"],
    "MLKEM_DK_HASH": ["MLKEM_DK_Z"],
    "MLKEM_DK_Z": ["MLKEM_DK_HASH"],
    "MLKEM_ENCAPSULATION_KEY_BYTES": ["MLKEM_VECTOR_BYTES"],
    # The functions of a back end, as they are called.
    "ntt": ["ntt_inverse"],
    "ntt_inverse": ["ntt"],
    "compress_u": ["compress_v"],
    "compress_v": ["compress_u"],
    "decompress_u": ["decompress_v"],
    "decompress_v": ["decompress_u"],
    # Hashes.
    "sha3_256": ["sha3_512"],
    "sha3_512": ["sha3_256"],
    "shake128_batch": ["shake256_batch"],
    "shake256_batch": ["shake128_batch"],
    "shake128_init": ["shake256_init"],
    "shake256_init": ["shake128_init"],
    # Variables that stand side by side.
    "a": ["b"],
    "b": ["a"],
    "x": ["y"],
    "y": ["x"],
    "u": ["v"],
    "v": ["u"],
    "s": ["e"],
    "e": ["s"],
    "d": ["z"],
    "z": ["d"],
    "d1": ["d2"],
    "d2": ["d1"],
    "e1": ["e2"],
    "e2": ["e1"],
    "even": ["odd"],
    "odd": ["even"],
    "low": ["high"],
    "high": ["low"],
    "first": ["second", "last"],
    "second": ["first"],
    "last": ["first"],
    "straight": ["crossed"],
    "crossed": ["straight"],
    "row": ["column"],
    "column": ["row"],
    "rho": ["sigma"],
    "sigma": ["rho"],
    "ek": ["dk"],
    "dk": ["ek"],
    "input": ["derived"],
    "derived": ["input"],
    "rejection": ["derived"],
    "ciphertext": ["again"],
    "again": ["ciphertext"],
    "true": ["false"],
    "false": ["true"],
}

# The mutants that are expected to pass, with the reason for each.
SIGN = "the number is shifted as an int, and every bit of it from bit %d on is its sign: %s"
SIGN_AVX2 = ("the instruction fills with the sign from a count of 15 on, and a number of this "
             "size has its sign from bit %d on: %s")
NEAREST = "it is at most 1664 in size"
OVER = "it is between -3329 and 766"
ROOM = "room that nothing uses"
DISJOINT = "the two have no bit in common, so either operation puts them together"
MASKED = "the bits that the two shifts fill differently are not in the mask that follows"
EQUIVALENT = [
    # Shifts that bring a sign down.
    ("return (int16_t)(nearest + (MLKEM_Q & nearest >> 15));", "15 -> 16", SIGN % (11, NEAREST)),
    ("return (int16_t)(nearest + (MLKEM_Q & nearest >> 15));", "15 -> 14", SIGN % (11, NEAREST)),
    ("const int16_t mask = (int16_t)(over >> 15);", "15 -> 16", SIGN % (12, OVER)),
    ("const int16_t mask = (int16_t)(over >> 15);", "15 -> 14", SIGN % (12, OVER)),
    ("values[i] = (uint16_t)(((832 - x) & (x - 2497)) >> 15 & 1);", "15 -> 16",
     SIGN % (12, "of either difference, which are less than 4096 in size")),
    ("values[i] = (uint16_t)(((832 - x) & (x - 2497)) >> 15 & 1);", "15 -> 14",
     SIGN % (12, "of either difference, which are less than 4096 in size")),
    ("nearest, _mm256_and_si256(_mm256_srai_epi16(nearest, 15), _mm256_set1_epi16(MLKEM_Q)));",
     "15 -> 16", SIGN_AVX2 % (11, NEAREST)),
    ("nearest, _mm256_and_si256(_mm256_srai_epi16(nearest, 15), _mm256_set1_epi16(MLKEM_Q)));",
     "15 -> 14", SIGN_AVX2 % (11, NEAREST)),
    ("const __m256i mask = _mm256_srai_epi16(over, 15);", "15 -> 16", SIGN_AVX2 % (12, OVER)),
    ("const __m256i mask = _mm256_srai_epi16(over, 15);", "15 -> 14", SIGN_AVX2 % (12, OVER)),
    # What a check of a key begins with.
    ("int16_t below = -1;", "1 -> 2",
     "a mask leaves the number as it is or makes it zero, and it is asked whether it is zero"),
    ("__m256i below = _mm256_set1_epi16(-1);", "1 -> 2",
     "a mask leaves a lane as it is or makes it zero, and what is read of it in the end is the "
     "top bit of each byte, which -2 has set as -1 does"),
    # Room.
    ("MLKEM_STREAM_ROOM = MLKEM_STREAM_BYTES + 8,", "8 -> 9", ROOM),
    ("__m256i zeta[3];", "3 -> 4", ROOM),
    ("__m256i zeta_qinv[3];", "3 -> 4", ROOM),
    ("__m256i zeta[2];", "2 -> 3", ROOM),
    ("__m256i zeta_qinv[2];", "2 -> 3", ROOM),
    ("uint8_t inputs[MLKEM_NOISE_MAX][MLKEM_SYM_BYTES + 1];", "1 -> 2", ROOM),
    ("struct mlkem_poly noise[2 * MLKEM_K];", "2 -> 3", ROOM),
    ("uint8_t seeds[2 * MLKEM_SYM_BYTES];", "2 -> 3", ROOM),
    ("uint8_t derived[2 * MLKEM_SYM_BYTES];", "2 -> 3", ROOM),
    ("sha3_512(derived, input, sizeof input);", "input -> derived #2",
     "the two are of one size"),
    # Bounds that are met at the same turn.
    ("for (size_t len = 2; len <= MLKEM_N / 4; len *= 2) {", "4 -> 3",
     "the lengths are powers of two, and 64 is the last one within either bound"),
    ("for (size_t i = 0; i < MLKEM_NOISE_BYTES / 32; i++) {", "32 -> 31", "four either way"),
    ("const __m256i bit = _mm256_setr_epi16(1 << 0, 1 << 1, 1 << 2, 1 << 3, 1 << 4, 1 << 5,",
     "<< -> >> #1", "a shift by nothing"),
    # Bits put together.
    ("const int16_t d1 = (int16_t)(stream[at] | (stream[at + 1] & 15) << 8);", "| -> ^",
     DISJOINT),
    ("const int16_t d2 = (int16_t)(stream[at + 1] >> 4 | stream[at + 2] << 4);", "| -> ^",
     DISJOINT),
    ("const int16_t d1 = (int16_t)(block[at] | (block[at + 1] & 15) << 8);", "| -> ^", DISJOINT),
    ("const int16_t d2 = (int16_t)(block[at + 1] >> 4 | block[at + 2] << 4);", "| -> ^",
     DISJOINT),
    ("const __m256i top = _mm256_set1_epi32(16 | 1 << 16);", "| -> ^", DISJOINT),
    ("const __m256i places = _mm256_set1_epi32(1 | 1 << 28);", "| -> ^", DISJOINT),
    ("const __m256i places = _mm256_set1_epi32(1 | 1 << 27);", "| -> ^", DISJOINT),
    ("const __m256i places = _mm256_set1_epi32(1 | 1 << 21);", "| -> ^", DISJOINT),
    ("_mm256_set1_epi16((int16_t)(message[2 * i] | message[2 * i + 1] << 8));", "| -> ^",
     DISJOINT),
    ("_mm256_or_si256(_mm256_slli_epi32(gammas, 16), _mm256_set1_epi32(MLKEM_R2));",
     "_mm256_or_si256 -> _mm256_xor_si256", DISJOINT),
    ("_mm256_or_si256(x, _mm256_slli_epi64(_mm256_bsrli_epi128(x, 8), ",
     "_mm256_or_si256 -> _mm256_xor_si256", DISJOINT),
    ("_mm_or_si128(_mm_bsrli_si128(first, 6), _mm_bslli_si128(second, 5)));",
     "_mm_or_si128 -> _mm_xor_si128", DISJOINT),
    ("_mm_or_si128(_mm_move_epi64(_mm256_castsi256_si128(x)),", "_mm_or_si128 -> _mm_xor_si128",
     DISJOINT),
    # Bits that differ and are dropped.
    ("_mm256_and_si256(bytes, ones), _mm256_and_si256(_mm256_srli_epi16(bytes, 1), ones));",
     "_mm256_srli_epi16 -> _mm256_srai_epi16", MASKED),
    ("_mm256_and_si256(_mm256_srli_epi16(sums, 2), twos));",
     "_mm256_srli_epi16 -> _mm256_srai_epi16", MASKED),
    ("_mm256_sub_epi8(_mm256_and_si256(_mm256_srli_epi16(fourths, 4), fours), three);",
     "_mm256_srli_epi16 -> _mm256_srai_epi16", MASKED),
    ("mlkem_store_avx2(out, i, _mm256_blend_epi16(_mm256_srai_epi32(even, 16), odd, 0xaa));",
     "_mm256_srai_epi32 -> _mm256_srli_epi32",
     "the half that the two shifts fill differently is taken from the other register"),
    ("const __m256i gammas = _mm256_cvtepu16_epi32(",
     "_mm256_cvtepu16_epi32 -> _mm256_cvtepi16_epi32",
     "the half that the two fill differently is shifted out in the next statement"),
    ("const __m256i y = _mm256_packus_epi32(", "_mm256_packus_epi32 -> _mm256_packs_epi32",
     "numbers of 11 bits, which either instruction packs as they are"),
    ("_mm_storeu_si128((__m128i *)(out + 22 * i), first);",
     "_mm_storeu_si128 -> _mm_storel_epi64",
     "the store that follows writes the bytes from 6 on, so the 8 that are left out here too"),
    ("16, 128, 1024, 32, 256);", "256 -> 257",
     "the last of the sixteen numbers has its second byte after the 8 that are loaded, where "
     "zeros are, so the number that is added to its product stays below the bits that are "
     "taken"),
    # The other way to a polynomial of the matrix.
    ("if (backend->uniform(accepted, streams[j]) >= MLKEM_N) {", ">= -> >",
     "a stream with exactly 256 numbers is then read again by algorithm 7 as it is written, "
     "which gives the same polynomial"),
    ("if (backend->uniform(accepted, streams[j]) >= MLKEM_N) {", "if (false)",
     "every polynomial is then sampled by algorithm 7 as it is written: the same polynomials, "
     "more slowly"),
]


def spare(line, numbers, reason):
    """The reasons for numbers in a list that nothing depends on: both
    changes of each number given, at each of the places given, which count
    from 1 among the places where the line has that number."""
    for number, places in numbers.items():
        for other in (number + 1, number - 1):
            for place in places:
                EQUIVALENT.append((line, "%d -> %d #%d" % (number, other, place), reason))


# mlkem_encode12_avx2. The numbers named for a -1 are its 1.
UNSTORED = ("the last four bytes of each half go nowhere: `halves` takes the twelve before "
            "them, and what it puts after the 24 is not stored")
spare("_mm256_setr_epi8(0,  1,  2,  4,  5,  6,  8,  9,  10, 12, 13, 14, -1, -1, -1, -1,",
      {1: [2, 3, 4, 5]}, UNSTORED)
spare("0,  1,  2,  4,  5,  6,  8,  9,  10, 12, 13, 14, -1, -1, -1, -1);", {1: [2, 3, 4, 5]},
      UNSTORED)
spare("const __m256i halves = _mm256_setr_epi32(0, 1, 2, 4, 5, 6, 7, 7);", {7: [1, 2]},
      "the last two of the eight are not stored")

# mlkem_decompress_u_avx2.
BEYOND_11 = ("of the four bytes that a number of 11 bits is taken with, the fourth holds none "
             "of its bits, and neither does the third where the number begins at bit 5 of the "
             "first or lower: this is such a byte, and the shift and the mask drop it")
spare("_mm256_setr_epi8(0,  1,  2,  3,  1,  2,  3,  4,  2,  3,  4,  5,  4,  5,  6,  7,",
      {2: [1], 3: [1, 2], 4: [1], 5: [1], 6: [1], 7: [1]}, BEYOND_11)
spare("5,  6,  7,  8,  6,  7,  8,  9,  7,  8,  9,  10, 9,  10, 11, 12);",
      {7: [1], 8: [1, 2], 9: [1], 10: [1], 11: [1], 12: [1]}, BEYOND_11)
spare("_mm256_setr_epi8(5,  6,  7,  8,  6,  7,  8,  9,  8,  9,  10, 11, 9,  10, 11, 12,",
      {7: [1], 8: [1], 9: [1], 10: [1], 11: [1, 2], 12: [1]}, BEYOND_11)
spare("10, 11, 12, 13, 11, 12, 13, 14, 13, 14, 15, -1, 14, 15, -1, -1);",
      {12: [1], 13: [1], 14: [1], 15: [1], 1: [1, 2, 3]}, BEYOND_11)

# mlkem_decompress_v_avx2.
BEYOND_5 = ("a number of 5 bits that begins at bit 3 of its byte or lower ends in that byte, "
            "and this is the byte after it, which the product shifts out")
spare("_mm256_setr_epi8(0, 1, 0, 1, 1, 2, 1, 2, 2, 3, 3, 4, 3, 4, 4, 5,",
      {1: [1], 2: [1], 4: [1], 5: [1]}, BEYOND_5)
spare("3, 4, 3, 4, 4, 5, 4, 5, 5, 6, 6, 7, 6, 7, 7, 8);", {4: [1], 5: [1], 7: [1], 8: [1]},
      BEYOND_5)

mutate.mechanical("crypto/mlkem.c", STAGES, SUITES, NAMES, EQUIVALENT)

# The lengths of the interface. The lengths that follow from the parameters
# are asserted to be these, so the compiler rejects every one of them.
HEADER = mutate.Region("crypto/mlkem.h")
for name, value in (("MLKEM_SEED_BYTES", 64), ("MLKEM_ENCAPSULATION_KEY_BYTES", 1568),
                    ("MLKEM_DECAPSULATION_KEY_BYTES", 3168), ("MLKEM_CIPHERTEXT_BYTES", 1568),
                    ("MLKEM_RANDOM_BYTES", 32), ("MLKEM_SHARED_SECRET_BYTES", 32)):
    for other in (value + 1, value - 1):
        mutate.add("mlkem.h: %s = %d" % (name, other), "crypto/mlkem.h",
                   HEADER.sub("%s = %d," % (name, value), "%s = %d," % (name, other)), STAGES,
                   SUITES)

# What is cleared behind an operation is the stack below the function that
# was called, so the work must not become part of that function. The build
# as released does not show it: there the function gives its frame back
# and jumps to cpu_wipe(), which then clears that frame as well. So these
# mutants also run in a build that is optimized less.
WORK_STAGES = [mutate.RELEASE, mutate.LESS_OPTIMIZED] + STAGES[1:]
OUT_OF_LINE = ("the compiler keeps a function of this size out of line by itself: the object "
               "code is the same with the attribute and without, at -O1, -O2, -O3 and -Os and "
               "in a generic build; the attribute makes a promise of it")
DEPTH = ("only the depth of the stack changes, by the frame that is no longer given back, and "
         "it stays within what is cleared: test_work in parts.c measures it")
SOURCE = mutate.Region("crypto/mlkem.c")
for worker in ("mlkem_keygen_work", "mlkem_encaps_work", "mlkem_decaps_work"):
    kind = "bool" if worker == "mlkem_encaps_work" else "void"
    old = "[[gnu::noinline]] static %s\n%s(" % (kind, worker)
    mutate.add("%s: may be inlined" % worker, "crypto/mlkem.c",
               SOURCE.sub(old, "static %s\n%s(" % (kind, worker)), WORK_STAGES, SUITES,
               None if worker == "mlkem_keygen_work" else OUT_OF_LINE)
    mutate.add("%s: always inlined" % worker, "crypto/mlkem.c",
               SOURCE.sub(old, "[[gnu::always_inline]] static inline %s\n%s(" % (kind, worker)),
               WORK_STAGES, SUITES)
for function in ("mlkem_pke_keygen", "mlkem_pke_encrypt", "mlkem_pke_decrypt"):
    old = "[[gnu::noinline]] static void %s(" % function
    mutate.add("%s: always inlined" % function, "crypto/mlkem.c",
               SOURCE.sub(old, "[[gnu::always_inline]] static inline void %s(" % function),
               STAGES, SUITES, DEPTH)

# A polynomial that is not aligned for the instructions that load it.
mutate.add("struct mlkem_poly: aligned to 16 bytes", "crypto/mlkem.c",
           SOURCE.sub("alignas(32) int16_t c[MLKEM_N];", "alignas(16) int16_t c[MLKEM_N];"),
           STAGES, SUITES)
