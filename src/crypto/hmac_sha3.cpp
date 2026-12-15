// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <crypto/hmac_sha3.h>

#include <crypto/cleanse.h>
#include <crypto/common.h>
#include <crypto/keccak.h>

#include <algorithm>
#include <cassert>
#include <cstring>
#include <limits>

namespace flow::crypto {
namespace {

/** The SHA-3 suffix bits 01 and the first bit of pad10*1 (FIPS 202, section B.2). */
constexpr uint8_t SHA3_DOMAIN{0x06};
constexpr uint8_t IPAD{0x36};
constexpr uint8_t OPAD{0x5c};

/** K0 xor ipad and K0 xor opad of FIPS 198-1, one block of the hash each. */
template <size_t D>
void KeyBlocks(std::span<const uint8_t> key, std::span<uint8_t, HMAC_SHA3<D>::BLOCK_SIZE> inner,
               std::span<uint8_t, HMAC_SHA3<D>::BLOCK_SIZE> outer) noexcept
{
    constexpr size_t B{HMAC_SHA3<D>::BLOCK_SIZE};
    uint8_t k0[B]{};
    if (key.size() > B) {
        KeccakSponge hash{B, SHA3_DOMAIN};
        hash.Absorb(key);
        hash.Squeeze({k0, D});
    } else {
        std::copy(key.begin(), key.end(), k0);
    }
    for (size_t i = 0; i < B; ++i) {
        inner[i] = k0[i] ^ IPAD;
        outer[i] = k0[i] ^ OPAD;
    }
    MemoryCleanse(k0, sizeof(k0));
}

/** The state of a hash with a rate of block.size() bytes after absorbing block. */
void AbsorbOneBlock(KeccakPermutationFn permute, std::span<const uint8_t> block,
                    uint64_t (&state)[KECCAK_LANES]) noexcept
{
    std::fill(std::begin(state), std::end(state), 0);
    for (size_t i = 0; i < block.size() / 8; ++i) state[i] = ReadLE64(block.data() + 8 * i);
    permute(state);
}

template <size_t D>
void Pbkdf2(std::span<const uint8_t> password, std::span<const uint8_t> salt, uint32_t iterations,
            std::span<uint8_t> out) noexcept
{
    constexpr size_t B{HMAC_SHA3<D>::BLOCK_SIZE};
    constexpr size_t LANES{D / 8};
    // From U_2 on, every HMAC hashes a message of exactly one digest behind
    // each key block, so the padding is the same every time: the domain
    // byte right after the digest, and the last bit of pad10*1 in the last
    // byte of the block. For SHA3-512 both fall into lane 8.
    constexpr size_t DOMAIN_LANE{D / 8};
    constexpr size_t LAST_LANE{B / 8 - 1};
    constexpr uint64_t LAST_BIT{0x80ULL << 56};

    assert(iterations >= 1);
    assert(out.size() <= uint64_t{std::numeric_limits<uint32_t>::max()} * D);

    const KeccakPermutationFn permute = KeccakActiveBackend().x1;
    uint64_t inner[KECCAK_LANES];
    uint64_t outer[KECCAK_LANES];
    {
        uint8_t inner_block[B];
        uint8_t outer_block[B];
        KeyBlocks<D>(password, inner_block, outer_block);
        AbsorbOneBlock(permute, inner_block, inner);
        AbsorbOneBlock(permute, outer_block, outer);
        MemoryCleanse(inner_block, sizeof(inner_block));
        MemoryCleanse(outer_block, sizeof(outer_block));
    }
    const HMAC_SHA3<D> prf{password};

    uint64_t state[KECCAK_LANES];
    uint64_t u[LANES];
    uint64_t t[LANES];
    uint8_t block[D];
    for (uint32_t i = 1; !out.empty(); ++i) {
        uint8_t index[4];
        WriteBE32(index, i);
        HMAC_SHA3<D> first{prf};
        first.Write(salt).Write(index).Finalize(block);
        for (size_t l = 0; l < LANES; ++l) t[l] = u[l] = ReadLE64(block + 8 * l);

        for (uint32_t j = 1; j < iterations; ++j) {
            std::memcpy(state, inner, sizeof(state));
            for (size_t l = 0; l < LANES; ++l) state[l] ^= u[l];
            state[DOMAIN_LANE] ^= SHA3_DOMAIN;
            state[LAST_LANE] ^= LAST_BIT;
            permute(state);
            for (size_t l = 0; l < LANES; ++l) u[l] = state[l];

            std::memcpy(state, outer, sizeof(state));
            for (size_t l = 0; l < LANES; ++l) state[l] ^= u[l];
            state[DOMAIN_LANE] ^= SHA3_DOMAIN;
            state[LAST_LANE] ^= LAST_BIT;
            permute(state);
            for (size_t l = 0; l < LANES; ++l) {
                u[l] = state[l];
                t[l] ^= u[l];
            }
        }

        for (size_t l = 0; l < LANES; ++l) WriteLE64(block + 8 * l, t[l]);
        const size_t take = std::min(out.size(), D);
        std::memcpy(out.data(), block, take);
        out = out.subspan(take);
    }

    MemoryCleanse(inner, sizeof(inner));
    MemoryCleanse(outer, sizeof(outer));
    MemoryCleanse(state, sizeof(state));
    MemoryCleanse(u, sizeof(u));
    MemoryCleanse(t, sizeof(t));
    MemoryCleanse(block, sizeof(block));
}

} // namespace

template <size_t DIGEST_SIZE>
HMAC_SHA3<DIGEST_SIZE>::HMAC_SHA3(std::span<const uint8_t> key) noexcept
    : m_inner{BLOCK_SIZE, SHA3_DOMAIN}, m_outer{BLOCK_SIZE, SHA3_DOMAIN}
{
    uint8_t inner[BLOCK_SIZE];
    uint8_t outer[BLOCK_SIZE];
    KeyBlocks<DIGEST_SIZE>(key, inner, outer);
    m_inner.Absorb(inner);
    m_outer.Absorb(outer);
    MemoryCleanse(inner, sizeof(inner));
    MemoryCleanse(outer, sizeof(outer));
}

template <size_t DIGEST_SIZE>
HMAC_SHA3<DIGEST_SIZE>& HMAC_SHA3<DIGEST_SIZE>::Write(std::span<const uint8_t> data) noexcept
{
    m_inner.Absorb(data);
    return *this;
}

template <size_t DIGEST_SIZE>
void HMAC_SHA3<DIGEST_SIZE>::Finalize(std::span<uint8_t, OUTPUT_SIZE> out) noexcept
{
    uint8_t inner_hash[DIGEST_SIZE];
    m_inner.Squeeze(inner_hash);
    m_outer.Absorb(inner_hash);
    m_outer.Squeeze(out);
    MemoryCleanse(inner_hash, sizeof(inner_hash));
}

template class HMAC_SHA3<32>;
template class HMAC_SHA3<64>;

void Pbkdf2HmacSha3_256(std::span<const uint8_t> password, std::span<const uint8_t> salt, uint32_t iterations,
                        std::span<uint8_t> out) noexcept
{
    Pbkdf2<32>(password, salt, iterations, out);
}

void Pbkdf2HmacSha3_512(std::span<const uint8_t> password, std::span<const uint8_t> salt, uint32_t iterations,
                        std::span<uint8_t> out) noexcept
{
    Pbkdf2<64>(password, salt, iterations, out);
}

} // namespace flow::crypto
