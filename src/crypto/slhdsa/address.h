// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Internal: hash addresses (FIPS 205 sections 4.2 and 4.3).

#ifndef FLOWCOIN_CRYPTO_SLHDSA_ADDRESS_H
#define FLOWCOIN_CRYPTO_SLHDSA_ADDRESS_H

#include <crypto/common.h>

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace flow::crypto::slhdsa::detail {

enum class AddressType : uint32_t {
    WOTS_HASH = 0,
    WOTS_PK = 1,
    TREE = 2,
    FORS_TREE = 3,
    FORS_ROOTS = 4,
    WOTS_PRF = 5,
    FORS_PRF = 6,
};

/**
 * ADRS: layer (4 bytes), tree (12), type (4), then key pair (4), chain or
 * tree height (4), hash or tree index (4). All fields are big-endian.
 *
 * Hashing reads the address as four little-endian 64-bit Keccak lanes;
 * TypeLane and IndexLane give lanes 2 and 3 directly, for code that varies
 * those fields across a batch.
 */
class Address
{
public:
    static constexpr size_t SIZE{32};

    void SetLayer(uint32_t layer) noexcept { WriteBE32(&m_bytes[0], layer); }
    void SetTree(uint64_t tree) noexcept
    {
        WriteBE32(&m_bytes[4], 0); // tree indices are below 2^(h - h') = 2^54
        WriteBE64(&m_bytes[8], tree);
    }
    void SetTypeAndClear(AddressType type) noexcept
    {
        WriteBE32(&m_bytes[16], static_cast<uint32_t>(type));
        std::memset(&m_bytes[20], 0, 12);
    }
    void SetKeyPair(uint32_t key_pair) noexcept { WriteBE32(&m_bytes[20], key_pair); }
    void SetChain(uint32_t chain) noexcept { WriteBE32(&m_bytes[24], chain); }
    void SetTreeHeight(uint32_t height) noexcept { WriteBE32(&m_bytes[24], height); }
    void SetHash(uint32_t hash) noexcept { WriteBE32(&m_bytes[28], hash); }
    void SetTreeIndex(uint32_t index) noexcept { WriteBE32(&m_bytes[28], index); }

    uint32_t KeyPair() const noexcept { return ReadBE32(&m_bytes[20]); }
    /** Bytes 8i .. 8i + 7 as a little-endian Keccak lane. */
    uint64_t Lane(size_t i) const noexcept { return ReadLE64(&m_bytes[8 * i]); }
    const uint8_t* data() const noexcept { return m_bytes.data(); }

    /** Lane 2 (bytes 16 .. 23) of an address with this type and key pair. */
    static constexpr uint64_t TypeLane(AddressType type, uint32_t key_pair) noexcept
    {
        return uint64_t{std::byteswap(static_cast<uint32_t>(type))} | uint64_t{std::byteswap(key_pair)} << 32;
    }
    /** Lane 3 (bytes 24 .. 31): chain or tree height, then hash or tree index. */
    static constexpr uint64_t IndexLane(uint32_t chain_or_height, uint32_t hash_or_index) noexcept
    {
        return uint64_t{std::byteswap(chain_or_height)} | uint64_t{std::byteswap(hash_or_index)} << 32;
    }

private:
    std::array<uint8_t, SIZE> m_bytes{};
};

} // namespace flow::crypto::slhdsa::detail

#endif // FLOWCOIN_CRYPTO_SLHDSA_ADDRESS_H
