// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Internal: the ML-KEM-768 parameter set (FIPS 203 section 8, table 2) and
// the byte layouts that follow from it (table 3, algorithms 13 to 16).

#ifndef FLOWCOIN_CRYPTO_MLKEM_PARAMS_H
#define FLOWCOIN_CRYPTO_MLKEM_PARAMS_H

#include <crypto/mlkem/mlkem.h>

#include <cstddef>
#include <cstdint>

namespace flow::crypto::mlkem::detail {

/** n: the ring is Z_q[X] / (X^256 + 1). */
inline constexpr size_t DEGREE{256};
/** q, the prime modulus. */
inline constexpr int16_t Q{3329};
/** k: vectors have K polynomials, the matrix K x K. */
inline constexpr size_t K{3};
/** eta_1 and eta_2, the widths of the centered binomial noise. */
inline constexpr unsigned ETA1{2};
inline constexpr unsigned ETA2{2};
/** d_u and d_v, the bits per ciphertext coefficient. */
inline constexpr unsigned DU{10};
inline constexpr unsigned DV{4};

/** Seeds, hashes, messages and shared secrets: 32 bytes. */
inline constexpr size_t SYM_SIZE{32};

/** ByteEncode_d of one polynomial. */
constexpr size_t EncodedSize(unsigned d) noexcept { return 32 * size_t{d}; }

inline constexpr size_t POLY_BYTES{EncodedSize(12)};
inline constexpr size_t POLYVEC_BYTES{K * POLY_BYTES};
/** The two parts of a ciphertext: c1 = ByteEncode_du(Compress_du(u)), c2 the same of v with d_v. */
inline constexpr size_t C1_SIZE{K * EncodedSize(DU)};
inline constexpr size_t C2_SIZE{EncodedSize(DV)};
/** PRF_eta output: 64 * eta bytes, the input of SamplePolyCBD_eta. */
inline constexpr size_t PRF_SIZE{64 * ETA1};

/** Encapsulation key = ByteEncode12(t) || rho. */
inline constexpr size_t EK_RHO_OFFSET{POLYVEC_BYTES};
/** Decapsulation key = dk_PKE || ek || H(ek) || z, dk_PKE = ByteEncode12(s). */
inline constexpr size_t DK_EK_OFFSET{POLYVEC_BYTES};
inline constexpr size_t DK_HASH_OFFSET{DK_EK_OFFSET + ENCAPSULATION_KEY_SIZE};
inline constexpr size_t DK_Z_OFFSET{DK_HASH_OFFSET + SYM_SIZE};

static_assert(ENCAPSULATION_KEY_SIZE == POLYVEC_BYTES + SYM_SIZE);
static_assert(DECAPSULATION_KEY_SIZE == DK_Z_OFFSET + SYM_SIZE);
static_assert(CIPHERTEXT_SIZE == C1_SIZE + C2_SIZE);
static_assert(SEED_SIZE == 2 * SYM_SIZE && ENCAPSULATION_SEED_SIZE == SYM_SIZE && SHARED_SECRET_SIZE == SYM_SIZE);
// The noise sampler implements eta = 2 only.
static_assert(ETA1 == 2 && ETA2 == 2);

} // namespace flow::crypto::mlkem::detail

#endif // FLOWCOIN_CRYPTO_MLKEM_PARAMS_H
