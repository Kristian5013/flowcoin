// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <bip324.h>

#include <crypto/cleanse.h>
#include <crypto/sha3.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <span>

namespace flow::net {

using crypto::mlkem::CIPHERTEXT_SIZE;
using crypto::mlkem::DECAPSULATION_KEY_SIZE;
using crypto::mlkem::ENCAPSULATION_KEY_SIZE;
using crypto::mlkem::ENCAPSULATION_SEED_SIZE;
using crypto::mlkem::SHARED_SECRET_SIZE;

BIP324Cipher::BIP324Cipher(std::span<const uint8_t, ENCAPSULATION_KEY_SIZE> our_encapsulation_key,
                           std::span<const uint8_t, DECAPSULATION_KEY_SIZE> our_decapsulation_key,
                           std::span<const uint8_t, ENCAPSULATION_SEED_SIZE> m) noexcept
{
    std::copy(our_encapsulation_key.begin(), our_encapsulation_key.end(), m_our_encapsulation_key.begin());
    std::copy(our_decapsulation_key.begin(), our_decapsulation_key.end(), m_our_decapsulation_key.begin());
    std::copy(m.begin(), m.end(), m_encapsulation_seed.begin());
}

std::span<const uint8_t, CIPHERTEXT_SIZE> BIP324Cipher::GetOurCiphertext() const noexcept
{
    return m_our_ciphertext;
}

void BIP324Cipher::Initialize(std::span<const uint8_t> their_message, bool initiator) noexcept
{
    // The ML-KEM-768 handshake. An initiator decapsulates the ciphertext the
    // responder answered with; a responder encapsulates against the
    // encapsulation key it was sent and keeps the ciphertext to answer with.
    std::array<uint8_t, SHARED_SECRET_SIZE> shared_secret{};
    if (initiator) {
        assert(their_message.size() == CIPHERTEXT_SIZE);
        const std::span<const uint8_t, CIPHERTEXT_SIZE> their_ciphertext{their_message.data(), CIPHERTEXT_SIZE};
        crypto::mlkem::Decapsulate(m_our_decapsulation_key, their_ciphertext, shared_secret);
    } else {
        assert(their_message.size() == ENCAPSULATION_KEY_SIZE);
        const std::span<const uint8_t, ENCAPSULATION_KEY_SIZE> their_key{their_message.data(), ENCAPSULATION_KEY_SIZE};
        crypto::mlkem::Encapsulate(their_key, m_encapsulation_seed, m_our_ciphertext, shared_secret);
    }

    // The transcript binds the session keys to this handshake: the
    // initiator's encapsulation key followed by the responder's ciphertext,
    // the same bytes on both sides.
    std::array<uint8_t, ENCAPSULATION_KEY_SIZE + CIPHERTEXT_SIZE> transcript{};
    const std::span<const uint8_t> initiator_key{initiator ? std::span<const uint8_t>(m_our_encapsulation_key)
                                                           : std::span<const uint8_t>(their_message)};
    const std::span<const uint8_t> responder_cipher{initiator ? std::span<const uint8_t>(their_message)
                                                              : std::span<const uint8_t>(m_our_ciphertext)};
    std::copy(initiator_key.begin(), initiator_key.end(), transcript.begin());
    std::copy(responder_cipher.begin(), responder_cipher.end(), transcript.begin() + ENCAPSULATION_KEY_SIZE);

    // The session keys from SHAKE256 over the shared secret and the
    // transcript: the length and packet keys of each side, the garbage
    // terminators and the session id, six 32-byte values in the order BIP
    // 324's HKDF expansion names them. SHAKE256 stands in for HKDF here, as
    // the specification says.
    std::array<uint8_t, 6 * 32> keying_material{};
    crypto::SHAKE256 shake;
    shake.Write(shared_secret);
    shake.Write(transcript);
    shake.Squeeze(keying_material);

    // The initiator sends with the initiator keys and receives with the
    // responder's; a responder is the mirror.
    const bool send_initiator_keys{initiator};
    auto key_at = [](const std::array<uint8_t, 6 * 32>& km, size_t offset) {
        return std::span<const uint8_t, crypto::CHACHA20_KEY_SIZE>(km.data() + offset, crypto::CHACHA20_KEY_SIZE);
    };
    (send_initiator_keys ? m_send_l_cipher : m_recv_l_cipher).emplace(key_at(keying_material, 0), REKEY_INTERVAL);
    (send_initiator_keys ? m_send_p_cipher : m_recv_p_cipher).emplace(key_at(keying_material, 32), REKEY_INTERVAL);
    (send_initiator_keys ? m_recv_l_cipher : m_send_l_cipher).emplace(key_at(keying_material, 64), REKEY_INTERVAL);
    (send_initiator_keys ? m_recv_p_cipher : m_send_p_cipher).emplace(key_at(keying_material, 96), REKEY_INTERVAL);

    // The garbage terminators: the first half for one side's sends, the
    // second half for the other's, as BIP 324 splits them.
    std::copy(keying_material.begin() + 128, keying_material.begin() + 128 + GARBAGE_TERMINATOR_LEN,
              (initiator ? m_send_garbage_terminator : m_recv_garbage_terminator).begin());
    std::copy(keying_material.begin() + 128 + GARBAGE_TERMINATOR_LEN, keying_material.begin() + 160,
              (initiator ? m_recv_garbage_terminator : m_send_garbage_terminator).begin());

    // The session id.
    std::copy(keying_material.begin() + 160, keying_material.end(), m_session_id.begin());

    // Wipe everything that could re-derive the keys.
    crypto::MemoryCleanse(shared_secret.data(), shared_secret.size());
    crypto::MemoryCleanse(transcript.data(), transcript.size());
    crypto::MemoryCleanse(keying_material.data(), keying_material.size());
    crypto::MemoryCleanse(m_our_decapsulation_key.data(), m_our_decapsulation_key.size());
    crypto::MemoryCleanse(m_encapsulation_seed.data(), m_encapsulation_seed.size());
}

void BIP324Cipher::Encrypt(std::span<const uint8_t> contents, std::span<const uint8_t> aad, bool ignore,
                           std::span<uint8_t> output) noexcept
{
    assert(output.size() == contents.size() + EXPANSION);

    // The 3-byte length under the send length cipher, least significant byte
    // first, as BIP 324 encodes it.
    const uint8_t length[LENGTH_LEN] = {uint8_t(contents.size()), uint8_t(contents.size() >> 8),
                                        uint8_t(contents.size() >> 16)};
    m_send_l_cipher->Crypt(length, output.first(LENGTH_LEN));

    // The header byte and the contents under the send packet cipher.
    const uint8_t header[HEADER_LEN]{uint8_t(ignore ? IGNORE_BIT : 0)};
    m_send_p_cipher->Encrypt(std::span<const uint8_t>(header, HEADER_LEN), contents, aad,
                             output.subspan(LENGTH_LEN));
}

uint32_t BIP324Cipher::DecryptLength(std::span<const uint8_t, LENGTH_LEN> input) noexcept
{
    uint8_t length[LENGTH_LEN];
    m_recv_l_cipher->Crypt(input, length);
    return uint32_t(length[0]) + (uint32_t(length[1]) << 8) + (uint32_t(length[2]) << 16);
}

bool BIP324Cipher::Decrypt(std::span<const uint8_t> input, std::span<const uint8_t> aad, bool& ignore,
                           std::span<uint8_t> contents) noexcept
{
    assert(input.size() + LENGTH_LEN == contents.size() + EXPANSION);

    uint8_t header[HEADER_LEN]{};
    if (!m_recv_p_cipher->Decrypt(input, aad, std::span<uint8_t>(header, HEADER_LEN), contents)) return false;
    ignore = (header[0] & IGNORE_BIT) == IGNORE_BIT;
    return true;
}

} // namespace flow::net
