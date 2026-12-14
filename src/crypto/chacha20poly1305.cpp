// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <crypto/chacha20poly1305.h>

#include <crypto/cleanse.h>
#include <crypto/common.h>
#include <crypto/ct.h>
#include <crypto/poly1305.h>

#include <algorithm>
#include <cassert>
#include <cstdlib>

namespace flow::crypto {
namespace {

/**
 * The text is encrypted and authenticated in pieces of this size, each
 * authenticated right after (or, when decrypting, right before) its
 * encryption, while it is still in the L1 cache.
 */
constexpr size_t CHUNK_SIZE{4096};

constexpr uint8_t ZEROS[16]{};

/**
 * A wrong buffer size is a bug in the caller; going on could write past a
 * buffer or send a plaintext unencrypted, so the process stops instead.
 */
inline void RequireSize(bool ok) noexcept
{
    if (!ok) [[unlikely]] std::abort();
}

/** The zero bytes that pad a field of len bytes to a multiple of 16 (pad16 in RFC 8439). */
std::span<const uint8_t> Padding(size_t len) noexcept
{
    return std::span<const uint8_t>{ZEROS}.first((16 - len % 16) % 16);
}

/** The last 16 bytes of the authenticated data: both lengths, little-endian. */
void UpdateLengths(Poly1305& poly, size_t aad_len, size_t text_len) noexcept
{
    uint8_t lengths[16];
    WriteLE64(lengths, aad_len);
    WriteLE64(lengths + 8, text_len);
    poly.Update(lengths);
}

/** The one-time Poly1305 key: the first half of block 0. Leaves the stream at block 1. */
class OneTimeKey
{
public:
    OneTimeKey(ChaCha20& chacha20, std::span<const uint8_t, CHACHA20POLY1305_NONCE_SIZE> nonce) noexcept
    {
        chacha20.Seek(nonce, 0);
        chacha20.Keystream(m_block);
    }
    OneTimeKey(const OneTimeKey&) = delete;
    OneTimeKey& operator=(const OneTimeKey&) = delete;
    ~OneTimeKey() { MemoryCleanse(m_block, sizeof(m_block)); }

    std::span<const uint8_t, POLY1305_KEY_SIZE> Key() const noexcept
    {
        return std::span<const uint8_t, CHACHA20_BLOCK_SIZE>{m_block}.first<POLY1305_KEY_SIZE>();
    }

private:
    uint8_t m_block[CHACHA20_BLOCK_SIZE];
};

} // namespace

ChaCha20Poly1305::ChaCha20Poly1305(std::span<const uint8_t, CHACHA20POLY1305_KEY_SIZE> key) noexcept
    : m_chacha20{key}
{
}

void ChaCha20Poly1305::SetKey(std::span<const uint8_t, CHACHA20POLY1305_KEY_SIZE> key) noexcept
{
    m_chacha20.SetKey(key);
}

void ChaCha20Poly1305::Encrypt(std::span<const uint8_t> plain1, std::span<const uint8_t> plain2,
                               std::span<const uint8_t> aad,
                               std::span<const uint8_t, CHACHA20POLY1305_NONCE_SIZE> nonce,
                               std::span<uint8_t> cipher) noexcept
{
    const size_t text_len = plain1.size() + plain2.size();
    RequireSize(cipher.size() == text_len + EXPANSION);
    Poly1305 poly{OneTimeKey{m_chacha20, nonce}.Key()};
    poly.Update(aad).Update(Padding(aad.size()));
    const auto encrypt = [&](std::span<const uint8_t> plain, std::span<uint8_t> out) {
        for (size_t pos = 0; pos < plain.size(); pos += CHUNK_SIZE) {
            const size_t n = std::min(CHUNK_SIZE, plain.size() - pos);
            m_chacha20.Crypt(plain.subspan(pos, n), out.subspan(pos, n));
            poly.Update(out.subspan(pos, n));
        }
    };
    encrypt(plain1, cipher.first(plain1.size()));
    encrypt(plain2, cipher.subspan(plain1.size(), plain2.size()));
    poly.Update(Padding(text_len));
    UpdateLengths(poly, aad.size(), text_len);
    poly.Finalize(cipher.last<CHACHA20POLY1305_TAG_SIZE>());
}

bool ChaCha20Poly1305::Decrypt(std::span<const uint8_t> cipher, std::span<const uint8_t> aad,
                               std::span<const uint8_t, CHACHA20POLY1305_NONCE_SIZE> nonce,
                               std::span<uint8_t> plain1, std::span<uint8_t> plain2) noexcept
{
    const size_t text_len = plain1.size() + plain2.size();
    RequireSize(cipher.size() == text_len + EXPANSION);
    Poly1305 poly{OneTimeKey{m_chacha20, nonce}.Key()};
    poly.Update(aad).Update(Padding(aad.size()));
    // Each piece is authenticated before it is decrypted, so in place the
    // ciphertext is read before it is overwritten. A forged packet is thus
    // decrypted too, but the plaintext is wiped before returning.
    const auto decrypt = [&](std::span<const uint8_t> in, std::span<uint8_t> plain) {
        for (size_t pos = 0; pos < in.size(); pos += CHUNK_SIZE) {
            const size_t n = std::min(CHUNK_SIZE, in.size() - pos);
            poly.Update(in.subspan(pos, n));
            m_chacha20.Crypt(in.subspan(pos, n), plain.subspan(pos, n));
        }
    };
    decrypt(cipher.first(plain1.size()), plain1);
    decrypt(cipher.subspan(plain1.size(), plain2.size()), plain2);
    poly.Update(Padding(text_len));
    UpdateLengths(poly, aad.size(), text_len);
    uint8_t expected[CHACHA20POLY1305_TAG_SIZE];
    poly.Finalize(expected);
    uint8_t valid = ConstantTimeEqualMask(expected, cipher.data() + text_len, CHACHA20POLY1305_TAG_SIZE);
    MemoryCleanse(expected, sizeof(expected));
    // Whether a packet is authentic is public; the tags are compared above
    // without leaking where they differ.
    Declassify(&valid, sizeof(valid));
    if (valid == 0) {
        MemoryCleanse(plain1.data(), plain1.size());
        MemoryCleanse(plain2.data(), plain2.size());
        return false;
    }
    return true;
}

void ChaCha20Poly1305::Keystream(std::span<const uint8_t, CHACHA20POLY1305_NONCE_SIZE> nonce,
                                 std::span<uint8_t> out) noexcept
{
    m_chacha20.Seek(nonce, 1);
    m_chacha20.Keystream(out);
}

FSChaCha20Poly1305::FSChaCha20Poly1305(std::span<const uint8_t, CHACHA20POLY1305_KEY_SIZE> key,
                                       uint32_t rekey_interval) noexcept
    : m_aead{key}, m_rekey_interval{rekey_interval}
{
    assert(rekey_interval > 0);
}

void FSChaCha20Poly1305::Encrypt(std::span<const uint8_t> plain1, std::span<const uint8_t> plain2,
                                 std::span<const uint8_t> aad, std::span<uint8_t> cipher) noexcept
{
    m_aead.Encrypt(plain1, plain2, aad, MakeChaCha20Nonce(m_packet_counter, m_rekey_counter), cipher);
    NextPacket();
}

bool FSChaCha20Poly1305::Decrypt(std::span<const uint8_t> cipher, std::span<const uint8_t> aad,
                                 std::span<uint8_t> plain1, std::span<uint8_t> plain2) noexcept
{
    const ChaCha20Nonce nonce = MakeChaCha20Nonce(m_packet_counter, m_rekey_counter);
    const bool valid = m_aead.Decrypt(cipher, aad, nonce, plain1, plain2);
    NextPacket();
    return valid;
}

void FSChaCha20Poly1305::NextPacket() noexcept
{
    if (++m_packet_counter == m_rekey_interval) {
        // The first 32 bytes of the encryption of zeros are those of the
        // keystream from block 1 on.
        uint8_t new_key[CHACHA20POLY1305_KEY_SIZE];
        m_aead.Keystream(MakeChaCha20Nonce(0xffffffff, m_rekey_counter), new_key);
        m_aead.SetKey(new_key);
        MemoryCleanse(new_key, sizeof(new_key));
        m_packet_counter = 0;
        ++m_rekey_counter;
    }
}

} // namespace flow::crypto
