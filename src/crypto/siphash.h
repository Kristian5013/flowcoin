// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// SipHash-2-4 (Aumasson and Bernstein, 2012), after Bitcoin Core's
// crypto/siphash: a keyed 64-bit hash for hash tables whose keys an
// adversary chooses, such as the outpoints of the UTXO cache. It is not a
// cryptographic hash in the sense of SHA-3; with a secret key its outputs
// cannot be predicted, so keys cannot be ground to collide in one bucket.

#ifndef FLOWCOIN_CRYPTO_SIPHASH_H
#define FLOWCOIN_CRYPTO_SIPHASH_H

#include <uint256.h>

#include <cstdint>
#include <span>

namespace flow::crypto {

/** SipHash-2-4 over a stream of bytes, written in any number of pieces. */
class SipHasher
{
public:
    /** The 128-bit key as two little-endian words: k0 holds key bytes 0 to 7. */
    SipHasher(uint64_t k0, uint64_t k1) noexcept;

    /** Hash eight bytes, the little-endian encoding of data. Only while the
     *  bytes written so far are a multiple of eight. */
    SipHasher& Write(uint64_t data) noexcept;
    SipHasher& Write(std::span<const uint8_t> data) noexcept;

    /** The hash of what was written. The hasher can be written to further. */
    uint64_t Finalize() const noexcept;

private:
    uint64_t m_v[4];
    uint64_t m_tail{0}; // the bytes past the last full word, little-endian
    uint8_t m_count{0}; // the bytes written, mod 256
};

/** SipHash-2-4 of the 32 bytes of value followed by the four little-endian
 *  bytes of extra: the hash of an outpoint, computed without the buffering of
 *  SipHasher. */
uint64_t SipHashUint256Extra(uint64_t k0, uint64_t k1, const uint256& value, uint32_t extra) noexcept;

} // namespace flow::crypto

#endif // FLOWCOIN_CRYPTO_SIPHASH_H
