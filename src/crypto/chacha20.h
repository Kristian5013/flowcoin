// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#ifndef FLOWCOIN_CRYPTO_CHACHA20_H
#define FLOWCOIN_CRYPTO_CHACHA20_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace flow::crypto {

inline constexpr size_t CHACHA20_KEY_SIZE{32};
inline constexpr size_t CHACHA20_NONCE_SIZE{12};
inline constexpr size_t CHACHA20_BLOCK_SIZE{64};

/** A 96-bit nonce, as in RFC 8439. */
using ChaCha20Nonce = std::array<uint8_t, CHACHA20_NONCE_SIZE>;

/** The nonce LE32(first) || LE64(second), the form BIP 324 counts in. */
ChaCha20Nonce MakeChaCha20Nonce(uint32_t first, uint64_t second) noexcept;

/**
 * Kernel: for blocks n = 0 .. count - 1, block (input[12] + n) of the
 * keystream, XORed with the 64 bytes at in + 64 n into out + 64 n, or
 * written there alone when in is null. input is the ChaCha20 state of RFC
 * 8439 section 2.3 (constants, key, counter, nonce), which is not changed.
 * The caller keeps input[12] + count <= 2^32. in and out may be the same
 * buffer but must not otherwise overlap.
 */
using ChaCha20BlocksFn = void (*)(const uint32_t* input, const uint8_t* in, uint8_t* out, size_t count) noexcept;

/** A ChaCha20 implementation. All back ends produce bit-identical results. */
struct ChaCha20Backend {
    std::string_view name;
    ChaCha20BlocksFn blocks{nullptr};
};

/** Back ends usable on this CPU, from the most portable to the fastest; the last is the default. */
std::span<const ChaCha20Backend> ChaCha20AvailableBackends() noexcept;

/** Back end currently used by ChaCha20. */
const ChaCha20Backend& ChaCha20ActiveBackend() noexcept;

/**
 * Switch the active back end by name ("portable", "avx2"). For tests and
 * benchmarks; must not race with encryption in other threads. Returns false
 * if the back end is not available on this CPU.
 */
bool ChaCha20SelectBackend(std::string_view name) noexcept;

/**
 * The ChaCha20 stream cipher of RFC 8439: a 256-bit key, a 96-bit nonce and
 * a 32-bit block counter. The position in the keystream is kept to the
 * byte, so a stream can be processed in pieces of any length.
 *
 * Past block 2^32 - 1 the block counter wraps to 0 and the first 32-bit
 * word of the nonce is incremented, as in Bitcoin Core: the 256 GiB of one
 * nonce continue with those of the next instead of repeating.
 */
class ChaCha20
{
public:
    /** The key, with the nonce and the block counter at zero. */
    explicit ChaCha20(std::span<const uint8_t, CHACHA20_KEY_SIZE> key) noexcept;
    ChaCha20(const ChaCha20&) noexcept = default;
    ChaCha20& operator=(const ChaCha20&) noexcept = default;
    ~ChaCha20();

    /** Replace the key; the nonce and the block counter go back to zero. */
    void SetKey(std::span<const uint8_t, CHACHA20_KEY_SIZE> key) noexcept;

    /** Move to the start of block block_counter of the keystream for nonce. */
    void Seek(std::span<const uint8_t, CHACHA20_NONCE_SIZE> nonce, uint32_t block_counter) noexcept;

    /**
     * out = in XOR the next in.size() keystream bytes. in and out have the
     * same size; they may be the same buffer but must not otherwise overlap.
     */
    void Crypt(std::span<const uint8_t> in, std::span<uint8_t> out) noexcept;

    /** Write the next out.size() keystream bytes to out. */
    void Keystream(std::span<uint8_t> out) noexcept;

private:
    void Run(const uint8_t* in, uint8_t* out, size_t len) noexcept;
    void DiscardBuffer() noexcept;
    void Blocks(const uint8_t* in, uint8_t* out, size_t count) noexcept;

    /** The state of RFC 8439 section 2.3; word 12 is the next block to produce. */
    uint32_t m_input[16]{};
    /** The block before m_input[12]; its last m_buffer_left bytes are still unused. */
    uint8_t m_buffer[CHACHA20_BLOCK_SIZE]{};
    size_t m_buffer_left{0};
};

/**
 * BIP 324's FSChaCha20: one ChaCha20 stream for a series of chunks, rekeyed
 * after every rekey_interval chunks. The new key is the next 32 bytes of
 * the stream; the stream then restarts at block 0 of the nonce LE32(0) ||
 * LE64(number of rekeyings), and the rest of the old block is not used.
 * BIP 324 encrypts the 3-byte packet lengths with it.
 */
class FSChaCha20
{
public:
    FSChaCha20(std::span<const uint8_t, CHACHA20_KEY_SIZE> key, uint32_t rekey_interval) noexcept;

    /** Encrypt or decrypt one chunk (the operations are the same); in and out as for ChaCha20::Crypt. */
    void Crypt(std::span<const uint8_t> in, std::span<uint8_t> out) noexcept;

private:
    ChaCha20 m_chacha20;
    uint32_t m_rekey_interval;
    uint32_t m_chunk_counter{0};
    uint64_t m_rekey_counter{0};
};

} // namespace flow::crypto

#endif // FLOWCOIN_CRYPTO_CHACHA20_H
