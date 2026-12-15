// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Hashing serialized objects: cSHAKE256 with one customization string per
// purpose (docs/SPEC.md, section 2.2).

#ifndef FLOWCOIN_HASH_H
#define FLOWCOIN_HASH_H

#include <crypto/sha3.h>
#include <serialize.h>
#include <uint256.h>

#include <cstdint>
#include <span>

namespace flow {

/**
 * A stream that hashes what is written to it with cSHAKE256. It starts as a
 * copy of a prototype that has already absorbed the customization string,
 * so the domain separation costs a copy instead of a permutation:
 *
 *     static const crypto::CSHAKE256 TXID_HASHER{"FLC/txid"};
 *     const uint256 txid = (HashWriter{TXID_HASHER} << body).GetHash();
 */
class HashWriter
{
public:
    explicit HashWriter(const crypto::CSHAKE256& prototype) noexcept : m_hasher{prototype} {}

    void write(std::span<const uint8_t> bytes) noexcept { m_hasher.Write(bytes); }

    template <typename T>
    HashWriter& operator<<(const T& obj)
    {
        Serialize(*this, obj);
        return *this;
    }

    /** The first 32 bytes of output. Nothing may be written after it. */
    uint256 GetHash() noexcept
    {
        uint256 hash;
        m_hasher.Squeeze(hash);
        return hash;
    }

private:
    crypto::CSHAKE256 m_hasher;
};

} // namespace flow

#endif // FLOWCOIN_HASH_H
