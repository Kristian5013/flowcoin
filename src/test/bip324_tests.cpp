// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// The BIP 324 transport (src/bip324.h): the ML-KEM-768 handshake between an
// initiator and a responder and the packet cipher of BIP 324 over the keys
// they agree, after Bitcoin Core's bip324_tests. The packet layer itself —
// FSChaCha20 for the lengths, FSChaCha20Poly1305 for the packets — is tested
// against BIP 324's vectors in crypto_chacha20poly1305_tests; here the
// handshake and the keys it derives are.

#include <test/util/framework.h>
#include <test/util/random.h>

#include <bip324.h>
#include <crypto/mlkem/mlkem.h>
#include <util/strencodings.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

using namespace flow;
using namespace flow::net;

namespace {

namespace mlkem = crypto::mlkem;

// One peer's ML-KEM-768 key pair and encapsulation randomness, drawn from a
// deterministic stream so that a failure reproduces.
struct Keys {
    std::array<uint8_t, mlkem::SEED_SIZE> seed{};
    std::array<uint8_t, mlkem::ENCAPSULATION_SEED_SIZE> m{};
    std::array<uint8_t, mlkem::ENCAPSULATION_KEY_SIZE> ek{};
    std::array<uint8_t, mlkem::DECAPSULATION_KEY_SIZE> dk{};
};

Keys DrawKeys(test::TestRng& rng)
{
    Keys keys;
    rng.Fill(keys.seed);
    rng.Fill(keys.m);
    mlkem::KeyGenFromSeed(keys.seed, keys.ek, keys.dk);
    return keys;
}

template <size_t N>
std::span<const uint8_t, N> Fixed(const std::array<uint8_t, N>& a)
{
    return std::span<const uint8_t, N>{a.data(), N};
}

// A cipher over a peer's keys, the spans the constructor takes made explicit.
BIP324Cipher MakeCipher(const Keys& keys)
{
    return BIP324Cipher{Fixed<mlkem::ENCAPSULATION_KEY_SIZE>(keys.ek),
                        Fixed<mlkem::DECAPSULATION_KEY_SIZE>(keys.dk),
                        Fixed<mlkem::ENCAPSULATION_SEED_SIZE>(keys.m)};
}

// Whether two byte ranges are equal. The spans the cipher returns have no
// operator== in this standard library, so compare their bytes.
bool SameBytes(std::span<const uint8_t> a, std::span<const uint8_t> b)
{
    return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin());
}

// Run the handshake: the responder encapsulates against the initiator's
// encapsulation key and answers with the ciphertext, the initiator
// decapsulates it. Both ciphers are initialized afterwards and share the
// session keys. The responder's own key pair is never used; only its
// encapsulation randomness m is.
void Handshake(const Keys& initiator, BIP324Cipher& initiator_cipher, BIP324Cipher& responder_cipher)
{
    responder_cipher.Initialize(std::span<const uint8_t>(initiator.ek.data(), initiator.ek.size()),
                                /*initiator=*/false);
    const std::span<const uint8_t, mlkem::CIPHERTEXT_SIZE> ciphertext = responder_cipher.GetOurCiphertext();
    initiator_cipher.Initialize(std::span<const uint8_t>(ciphertext.data(), ciphertext.size()),
                                /*initiator=*/true);
}

FLOW_TEST(bip324, handshake_agrees_on_session_keys)
{
    test::TestRng rng{"bip324-handshake"};
    const Keys initiator = DrawKeys(rng);
    const Keys responder = DrawKeys(rng);

    BIP324Cipher initiator_cipher = MakeCipher(initiator);
    BIP324Cipher responder_cipher = MakeCipher(responder);
    Handshake(initiator, initiator_cipher, responder_cipher);

    // The two peers agree on the session keys: the same session id, and each
    // side sends with the garbage terminator the other expects to receive.
    FLOW_CHECK(SameBytes(initiator_cipher.GetSessionID(), responder_cipher.GetSessionID()));
    FLOW_CHECK(SameBytes(initiator_cipher.GetSendGarbageTerminator(),
                         responder_cipher.GetReceiveGarbageTerminator()));
    FLOW_CHECK(SameBytes(responder_cipher.GetSendGarbageTerminator(),
                         initiator_cipher.GetReceiveGarbageTerminator()));

    // The session id is not all zeros, so the derivation ran.
    const auto session_id = initiator_cipher.GetSessionID();
    FLOW_CHECK(!std::all_of(session_id.begin(), session_id.end(), [](uint8_t b) { return b == 0; }));
}

FLOW_TEST(bip324, handshake_known_answer)
{
    // The keys and the packet are fixed, so every byte the transport derives
    // is pinned: the session id and the garbage terminators SHAKE256 produces
    // from the shared secret and the transcript, and the first packet under
    // the keys the handshake agreed. A change to the derivation order, the
    // side a cipher sends with, or the packet layer moves one of these.
    test::TestRng rng{"bip324-golden"};
    const Keys initiator = DrawKeys(rng);
    const Keys responder = DrawKeys(rng);
    BIP324Cipher initiator_cipher = MakeCipher(initiator);
    BIP324Cipher responder_cipher = MakeCipher(responder);
    Handshake(initiator, initiator_cipher, responder_cipher);

    auto golden = [](std::string_view hex) { return TryParseHex(hex).value(); };
    FLOW_CHECK(SameBytes(initiator_cipher.GetSessionID(),
                         golden("87be21d0b0aa81aecea68e52f126b64a49bcd062a4ab1105fc436c827a1a1851")));
    FLOW_CHECK(SameBytes(initiator_cipher.GetSendGarbageTerminator(),
                         golden("7033f89e37b712c23688c9bb4e67c049")));
    FLOW_CHECK(SameBytes(initiator_cipher.GetReceiveGarbageTerminator(),
                         golden("d3d913e757e21daa6b054bd8327257ea")));

    const std::vector<uint8_t> contents{0xde, 0xad, 0xbe, 0xef};
    const std::vector<uint8_t> aad{0x01, 0x02};
    std::vector<uint8_t> output(contents.size() + BIP324Cipher::EXPANSION);
    initiator_cipher.Encrypt(contents, aad, /*ignore=*/false, output);
    FLOW_CHECK(SameBytes(output, golden("d02e6e554bbabed9799b167d610fd63887e0b6a3575f8f28")));

    // The responder reads that same packet back.
    const uint32_t length = responder_cipher.DecryptLength(
        std::span<const uint8_t, BIP324Cipher::LENGTH_LEN>(output.data(), BIP324Cipher::LENGTH_LEN));
    FLOW_CHECK_EQUAL(length, uint32_t(contents.size()));
    std::vector<uint8_t> decrypted(contents.size());
    bool ignore = false;
    FLOW_CHECK(responder_cipher.Decrypt(
        std::span<const uint8_t>(output.data() + BIP324Cipher::LENGTH_LEN,
                                 output.size() - BIP324Cipher::LENGTH_LEN),
        aad, ignore, decrypted));
    FLOW_CHECK(!ignore);
    FLOW_CHECK(decrypted == contents);
}

FLOW_TEST(bip324, packet_round_trip)
{
    test::TestRng rng{"bip324-round-trip"};
    const Keys initiator = DrawKeys(rng);
    const Keys responder = DrawKeys(rng);

    BIP324Cipher initiator_cipher = MakeCipher(initiator);
    BIP324Cipher responder_cipher = MakeCipher(responder);
    Handshake(initiator, initiator_cipher, responder_cipher);

    const std::vector<uint8_t> contents{1, 2, 3, 4, 5};
    const std::vector<uint8_t> aad{9, 8, 7};

    // The initiator sends a packet; the responder reads its length, then the
    // packet, and gets the contents back with the ignore bit clear.
    std::vector<uint8_t> output(contents.size() + BIP324Cipher::EXPANSION);
    initiator_cipher.Encrypt(contents, aad, /*ignore=*/false, output);

    const uint32_t length = responder_cipher.DecryptLength(
        std::span<const uint8_t, BIP324Cipher::LENGTH_LEN>(output.data(), BIP324Cipher::LENGTH_LEN));
    FLOW_CHECK_EQUAL(length, uint32_t(contents.size()));

    std::vector<uint8_t> decrypted(contents.size());
    bool ignore = false;
    FLOW_CHECK(responder_cipher.Decrypt(
        std::span<const uint8_t>(output.data() + BIP324Cipher::LENGTH_LEN,
                                 output.size() - BIP324Cipher::LENGTH_LEN),
        aad, ignore, decrypted));
    FLOW_CHECK(!ignore);
    FLOW_CHECK(decrypted == contents);

    // The reverse direction, with the ignore bit set: the initiator reads
    // what the responder sent.
    std::vector<uint8_t> output2(contents.size() + BIP324Cipher::EXPANSION);
    responder_cipher.Encrypt(contents, aad, /*ignore=*/true, output2);

    const uint32_t length2 = initiator_cipher.DecryptLength(
        std::span<const uint8_t, BIP324Cipher::LENGTH_LEN>(output2.data(), BIP324Cipher::LENGTH_LEN));
    FLOW_CHECK_EQUAL(length2, uint32_t(contents.size()));

    std::vector<uint8_t> decrypted2(contents.size());
    bool ignore2 = false;
    FLOW_CHECK(initiator_cipher.Decrypt(
        std::span<const uint8_t>(output2.data() + BIP324Cipher::LENGTH_LEN,
                                 output2.size() - BIP324Cipher::LENGTH_LEN),
        aad, ignore2, decrypted2));
    FLOW_CHECK(ignore2);
    FLOW_CHECK(decrypted2 == contents);
}

FLOW_TEST(bip324, rekey_after_224_packets)
{
    test::TestRng rng{"bip324-rekey"};
    const Keys initiator = DrawKeys(rng);
    const Keys responder = DrawKeys(rng);

    BIP324Cipher initiator_cipher = MakeCipher(initiator);
    BIP324Cipher responder_cipher = MakeCipher(responder);
    Handshake(initiator, initiator_cipher, responder_cipher);

    // More than one rekey interval of packets, each a round trip. The ciphers
    // rekey every 224 packets on their own; if the keystream did not roll
    // over, a packet past the first 224 would not decrypt.
    for (uint32_t i = 0; i < BIP324Cipher::REKEY_INTERVAL + 1; ++i) {
        const std::vector<uint8_t> contents{uint8_t(i), uint8_t(i >> 8)};
        std::vector<uint8_t> output(contents.size() + BIP324Cipher::EXPANSION);
        initiator_cipher.Encrypt(contents, {}, /*ignore=*/false, output);

        const uint32_t length = responder_cipher.DecryptLength(
            std::span<const uint8_t, BIP324Cipher::LENGTH_LEN>(output.data(), BIP324Cipher::LENGTH_LEN));
        FLOW_CHECK_EQUAL(length, uint32_t(contents.size()));

        std::vector<uint8_t> decrypted(contents.size());
        bool ignore = false;
        FLOW_CHECK(responder_cipher.Decrypt(
            std::span<const uint8_t>(output.data() + BIP324Cipher::LENGTH_LEN,
                                     output.size() - BIP324Cipher::LENGTH_LEN),
            {}, ignore, decrypted));
        FLOW_CHECK(decrypted == contents);
    }
}

} // namespace
