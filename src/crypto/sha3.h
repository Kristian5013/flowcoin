// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#ifndef FLOWCOIN_CRYPTO_SHA3_H
#define FLOWCOIN_CRYPTO_SHA3_H

#include <crypto/keccak.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace flow::crypto {

/**
 * Keccak sponge over Keccak-p[1600, 24] with byte-granular absorb and squeeze
 * (FIPS 202, section 4). The domain-separation byte holds the suffix bits
 * plus the first padding bit: 0x06 for SHA-3, 0x1F for SHAKE, 0x04 for cSHAKE.
 */
class KeccakSponge
{
public:
    KeccakSponge(size_t rate_bytes, uint8_t domain_byte) noexcept;
    ~KeccakSponge();
    KeccakSponge(const KeccakSponge&) = default;
    KeccakSponge& operator=(const KeccakSponge&) = default;

    /** Absorb more input. Must not be called after the first Squeeze. */
    void Absorb(std::span<const uint8_t> data) noexcept;
    /** Produce output. The first call pads and finalizes the input. */
    void Squeeze(std::span<uint8_t> out) noexcept;
    /** Return to the empty state (same rate and domain byte). */
    void Reset() noexcept;

    size_t Rate() const noexcept { return m_rate; }
    bool IsSqueezing() const noexcept { return m_squeezing; }

private:
    void Pad() noexcept;

    uint64_t m_state[KECCAK_LANES];
    size_t m_rate;
    size_t m_pos{0};
    uint8_t m_domain;
    bool m_squeezing{false};
};

/** SHA3-256 (FIPS 202). */
class SHA3_256
{
public:
    static constexpr size_t OUTPUT_SIZE{32};
    SHA3_256() noexcept : m_sponge{136, 0x06} {}
    SHA3_256& Write(std::span<const uint8_t> data) noexcept { m_sponge.Absorb(data); return *this; }
    void Finalize(std::span<uint8_t, OUTPUT_SIZE> out) noexcept { m_sponge.Squeeze(out); }
    SHA3_256& Reset() noexcept { m_sponge.Reset(); return *this; }

private:
    KeccakSponge m_sponge;
};

/** SHA3-512 (FIPS 202). */
class SHA3_512
{
public:
    static constexpr size_t OUTPUT_SIZE{64};
    SHA3_512() noexcept : m_sponge{72, 0x06} {}
    SHA3_512& Write(std::span<const uint8_t> data) noexcept { m_sponge.Absorb(data); return *this; }
    void Finalize(std::span<uint8_t, OUTPUT_SIZE> out) noexcept { m_sponge.Squeeze(out); }
    SHA3_512& Reset() noexcept { m_sponge.Reset(); return *this; }

private:
    KeccakSponge m_sponge;
};

/** SHAKE128 extendable-output function (FIPS 202). */
class SHAKE128
{
public:
    static constexpr size_t RATE{168};
    SHAKE128() noexcept : m_sponge{RATE, 0x1F} {}
    SHAKE128& Write(std::span<const uint8_t> data) noexcept { m_sponge.Absorb(data); return *this; }
    /** Can be called repeatedly; output continues where the last call stopped. */
    void Squeeze(std::span<uint8_t> out) noexcept { m_sponge.Squeeze(out); }
    SHAKE128& Reset() noexcept { m_sponge.Reset(); return *this; }

private:
    KeccakSponge m_sponge;
};

/** SHAKE256 extendable-output function (FIPS 202). */
class SHAKE256
{
public:
    static constexpr size_t RATE{136};
    SHAKE256() noexcept : m_sponge{RATE, 0x1F} {}
    SHAKE256& Write(std::span<const uint8_t> data) noexcept { m_sponge.Absorb(data); return *this; }
    /** Can be called repeatedly; output continues where the last call stopped. */
    void Squeeze(std::span<uint8_t> out) noexcept { m_sponge.Squeeze(out); }
    SHAKE256& Reset() noexcept { m_sponge.Reset(); return *this; }

private:
    KeccakSponge m_sponge;
};

/**
 * cSHAKE128 / cSHAKE256 (NIST SP 800-185) with function name N and
 * customization string S. The prefix bytepad(encode_string(N) ||
 * encode_string(S), rate) is absorbed by the constructor. Copying a
 * constructed object reuses that midstate, so domain separation costs nothing
 * per hash. With N and S both empty this is plain SHAKE, as the standard requires.
 */
class CSHAKE
{
public:
    CSHAKE(size_t rate_bytes, std::span<const uint8_t> function_name,
           std::span<const uint8_t> customization) noexcept;
    CSHAKE& Write(std::span<const uint8_t> data) noexcept { m_sponge.Absorb(data); return *this; }
    void Squeeze(std::span<uint8_t> out) noexcept { m_sponge.Squeeze(out); }

private:
    KeccakSponge m_sponge;
};

/** cSHAKE256 with an empty function name and the given customization string. */
class CSHAKE256 : public CSHAKE
{
public:
    explicit CSHAKE256(std::string_view customization) noexcept;
};

// One-shot helpers.
std::array<uint8_t, 32> Sha3_256(std::span<const uint8_t> data) noexcept;
std::array<uint8_t, 64> Sha3_512(std::span<const uint8_t> data) noexcept;
void Shake128(std::span<uint8_t> out, std::span<const uint8_t> data) noexcept;
void Shake256(std::span<uint8_t> out, std::span<const uint8_t> data) noexcept;

} // namespace flow::crypto

#endif // FLOWCOIN_CRYPTO_SHA3_H
