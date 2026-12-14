// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#ifndef FLOWCOIN_CRYPTO_CHACHA20POLY1305_H
#define FLOWCOIN_CRYPTO_CHACHA20POLY1305_H

#include <crypto/chacha20.h>

#include <cstddef>
#include <cstdint>
#include <span>

namespace flow::crypto {

inline constexpr size_t CHACHA20POLY1305_KEY_SIZE{32};
inline constexpr size_t CHACHA20POLY1305_NONCE_SIZE{12};
inline constexpr size_t CHACHA20POLY1305_TAG_SIZE{16};

/**
 * AEAD_CHACHA20_POLY1305 of RFC 8439 section 2.8. A ciphertext is the
 * encrypted plaintext followed by the 16-byte tag. A nonce must never be
 * used twice with one key.
 *
 * The plaintext may be given in two parts, as BIP 324 sends a header byte
 * and the contents; the result is that of their concatenation. Each part may
 * be the same memory as its place in the ciphertext (in-place operation) but
 * must not otherwise overlap it.
 */
class ChaCha20Poly1305
{
public:
    static constexpr size_t EXPANSION{CHACHA20POLY1305_TAG_SIZE};

    explicit ChaCha20Poly1305(std::span<const uint8_t, CHACHA20POLY1305_KEY_SIZE> key) noexcept;

    void SetKey(std::span<const uint8_t, CHACHA20POLY1305_KEY_SIZE> key) noexcept;

    /** cipher.size() must be plain1.size() + plain2.size() + EXPANSION. */
    void Encrypt(std::span<const uint8_t> plain1, std::span<const uint8_t> plain2, std::span<const uint8_t> aad,
                 std::span<const uint8_t, CHACHA20POLY1305_NONCE_SIZE> nonce, std::span<uint8_t> cipher) noexcept;

    void Encrypt(std::span<const uint8_t> plain, std::span<const uint8_t> aad,
                 std::span<const uint8_t, CHACHA20POLY1305_NONCE_SIZE> nonce, std::span<uint8_t> cipher) noexcept
    {
        Encrypt(plain, {}, aad, nonce, cipher);
    }

    /**
     * Authenticate and decrypt; cipher.size() must be plain1.size() +
     * plain2.size() + EXPANSION. Returns false if the tag does not match,
     * and the plaintext buffers are then zeroed.
     */
    [[nodiscard]] bool Decrypt(std::span<const uint8_t> cipher, std::span<const uint8_t> aad,
                               std::span<const uint8_t, CHACHA20POLY1305_NONCE_SIZE> nonce,
                               std::span<uint8_t> plain1, std::span<uint8_t> plain2) noexcept;

    [[nodiscard]] bool Decrypt(std::span<const uint8_t> cipher, std::span<const uint8_t> aad,
                               std::span<const uint8_t, CHACHA20POLY1305_NONCE_SIZE> nonce,
                               std::span<uint8_t> plain) noexcept
    {
        return Decrypt(cipher, aad, nonce, plain, {});
    }

    /** The keystream Encrypt would XOR into a plaintext: block 1 on of the nonce. */
    void Keystream(std::span<const uint8_t, CHACHA20POLY1305_NONCE_SIZE> nonce, std::span<uint8_t> out) noexcept;

private:
    ChaCha20 m_chacha20;
};

/**
 * BIP 324's FSChaCha20Poly1305: ChaCha20Poly1305 for a series of packets.
 * Packet i uses the nonce LE32(i mod rekey_interval) || LE64(i /
 * rekey_interval), and after every rekey_interval packets the key is
 * replaced by the first 32 bytes of the encryption of 32 zero bytes under
 * the nonce LE32(0xffffffff) || LE64(number of rekeyings so far). An instance
 * either only encrypts or only decrypts; a packet that fails to decrypt
 * still counts.
 */
class FSChaCha20Poly1305
{
public:
    static constexpr size_t EXPANSION{CHACHA20POLY1305_TAG_SIZE};

    FSChaCha20Poly1305(std::span<const uint8_t, CHACHA20POLY1305_KEY_SIZE> key, uint32_t rekey_interval) noexcept;

    void Encrypt(std::span<const uint8_t> plain1, std::span<const uint8_t> plain2, std::span<const uint8_t> aad,
                 std::span<uint8_t> cipher) noexcept;

    void Encrypt(std::span<const uint8_t> plain, std::span<const uint8_t> aad, std::span<uint8_t> cipher) noexcept
    {
        Encrypt(plain, {}, aad, cipher);
    }

    [[nodiscard]] bool Decrypt(std::span<const uint8_t> cipher, std::span<const uint8_t> aad,
                               std::span<uint8_t> plain1, std::span<uint8_t> plain2) noexcept;

    [[nodiscard]] bool Decrypt(std::span<const uint8_t> cipher, std::span<const uint8_t> aad,
                               std::span<uint8_t> plain) noexcept
    {
        return Decrypt(cipher, aad, plain, {});
    }

private:
    void NextPacket() noexcept;

    ChaCha20Poly1305 m_aead;
    uint32_t m_rekey_interval;
    uint32_t m_packet_counter{0};
    uint64_t m_rekey_counter{0};
};

} // namespace flow::crypto

#endif // FLOWCOIN_CRYPTO_CHACHA20POLY1305_H
