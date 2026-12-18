// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#ifndef FLOWCOIN_BIP324_H
#define FLOWCOIN_BIP324_H

#include <crypto/chacha20.h>
#include <crypto/chacha20poly1305.h>
#include <crypto/mlkem/mlkem.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace flow::net {

/**
 * The BIP 324 packet cipher, the transport under a peer connection: the key
 * agreement, the stream cipher of the 3-byte lengths and the AEAD of the
 * packets, encapsulated as BIP 324 specifies. After Bitcoin Core's
 * BIP324Cipher, with one change: Core agrees its session keys with an ECDH
 * of an EllSwift key pair, FlowCoin with an ML-KEM-768 key encapsulation, so
 * the handshake is post-quantum. The shared secret is 32 bytes either way,
 * and from there the packet layer is Core's: the lengths under FSChaCha20,
 * the packets under FSChaCha20Poly1305, both rekeyed every 224 packets.
 *
 * One instance either sends or receives. The handshake runs once, through
 * Initialize: the initiator generates its ML-KEM key pair, sends its
 * encapsulation key and initializes with the ciphertext the responder answers
 * with; the responder initializes with the encapsulation key it was sent and
 * hands back the ciphertext to answer with. Session keys come from SHAKE256
 * over the shared secret and the handshake transcript, as section 5 of the
 * specification says. The caller does not see ML-KEM: it hands over keys and
 * gets an encrypted channel.
 */
class BIP324Cipher
{
public:
    static constexpr size_t SESSION_ID_LEN{32};
    static constexpr size_t GARBAGE_TERMINATOR_LEN{16};
    static constexpr uint32_t REKEY_INTERVAL{224};
    static constexpr size_t LENGTH_LEN{3};
    static constexpr size_t HEADER_LEN{1};
    static constexpr size_t EXPANSION{LENGTH_LEN + HEADER_LEN + crypto::FSChaCha20Poly1305::EXPANSION};
    static constexpr uint8_t IGNORE_BIT{0x80};

    /** Our ML-KEM-768 key pair and the encapsulation randomness m, from a
     *  fresh key generation per connection. The keys are kept only until
     *  Initialize, after which the shared secret is all that remains. */
    BIP324Cipher(std::span<const uint8_t, crypto::mlkem::ENCAPSULATION_KEY_SIZE> our_encapsulation_key,
                 std::span<const uint8_t, crypto::mlkem::DECAPSULATION_KEY_SIZE> our_decapsulation_key,
                 std::span<const uint8_t, crypto::mlkem::ENCAPSULATION_SEED_SIZE> m) noexcept;

    /** Run the handshake. their_message is the other side's: the ciphertext
     *  for an initiator, the encapsulation key for a responder. initiator
     *  says which side we are. Derives the session keys from the shared
     *  secret and the transcript; only afterwards may a packet be encrypted
     *  or decrypted. A responder's ciphertext to answer with is then in
     *  GetOurCiphertext. */
    void Initialize(std::span<const uint8_t> their_message, bool initiator) noexcept;

    /** Whether the handshake has run. */
    explicit operator bool() const noexcept { return m_send_p_cipher.has_value(); }

    /** The ciphertext a responder sends back, after Initialize. */
    std::span<const uint8_t, crypto::mlkem::CIPHERTEXT_SIZE> GetOurCiphertext() const noexcept;

    /** Our encapsulation key, the initiator's first bytes on the wire. Public
     *  information, so it outlives Initialize, unlike the decapsulation key
     *  and the encapsulation randomness. */
    std::span<const uint8_t, crypto::mlkem::ENCAPSULATION_KEY_SIZE> GetOurEncapsulationKey() const noexcept
    {
        return m_our_encapsulation_key;
    }

    /** Encrypt a packet. output.size() must be contents.size() + EXPANSION. */
    void Encrypt(std::span<const uint8_t> contents, std::span<const uint8_t> aad, bool ignore,
                 std::span<uint8_t> output) noexcept;

    /** Decrypt the length of a packet. input.size() must be LENGTH_LEN. */
    uint32_t DecryptLength(std::span<const uint8_t, LENGTH_LEN> input) noexcept;

    /** Decrypt a packet. input.size() + LENGTH_LEN must be
     *  contents.size() + EXPANSION, and contents.size() the length
     *  DecryptLength returned. False if the tag does not match, and the
     *  ignore bit says the packet was meant to be skipped. */
    bool Decrypt(std::span<const uint8_t> input, std::span<const uint8_t> aad, bool& ignore,
                 std::span<uint8_t> contents) noexcept;

    /** The session id, after Initialize. */
    std::span<const uint8_t, SESSION_ID_LEN> GetSessionID() const noexcept { return m_session_id; }

    /** The garbage terminator we send, after Initialize. */
    std::span<const uint8_t, GARBAGE_TERMINATOR_LEN> GetSendGarbageTerminator() const noexcept
    {
        return m_send_garbage_terminator;
    }

    /** The garbage terminator we expect to receive, after Initialize. */
    std::span<const uint8_t, GARBAGE_TERMINATOR_LEN> GetReceiveGarbageTerminator() const noexcept
    {
        return m_recv_garbage_terminator;
    }

private:
    std::optional<crypto::FSChaCha20> m_send_l_cipher;
    std::optional<crypto::FSChaCha20> m_recv_l_cipher;
    std::optional<crypto::FSChaCha20Poly1305> m_send_p_cipher;
    std::optional<crypto::FSChaCha20Poly1305> m_recv_p_cipher;

    // The ML-KEM-768 key material, kept until Initialize has derived the
    // session keys, then wiped: the encapsulation key the initiator sends,
    // the decapsulation key it decapsulates the responder's ciphertext with,
    // and the encapsulation randomness m the responder encapsulates with.
    std::array<uint8_t, crypto::mlkem::ENCAPSULATION_KEY_SIZE> m_our_encapsulation_key{};
    std::array<uint8_t, crypto::mlkem::DECAPSULATION_KEY_SIZE> m_our_decapsulation_key{};
    std::array<uint8_t, crypto::mlkem::ENCAPSULATION_SEED_SIZE> m_encapsulation_seed{};

    std::array<uint8_t, crypto::mlkem::CIPHERTEXT_SIZE> m_our_ciphertext{};
    std::array<uint8_t, SESSION_ID_LEN> m_session_id{};
    std::array<uint8_t, GARBAGE_TERMINATOR_LEN> m_send_garbage_terminator{};
    std::array<uint8_t, GARBAGE_TERMINATOR_LEN> m_recv_garbage_terminator{};
};

} // namespace flow::net

#endif // FLOWCOIN_BIP324_H
