// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Constant-time tests. Each test marks the secret inputs of an operation
// with Classify (src/crypto/ct.h) and runs it. In a build configured with
// -DFLOWCOIN_CT_VALGRIND=ON, ctest runs these tests under valgrind, which
// then reports every branch and memory access that depends on a secret. In
// other builds they only check that the operations work.

#include <test/util/chacha20poly1305_backends.h>
#include <test/util/framework.h>
#include <test/util/keccak_backends.h>
#include <test/util/mlkem_backends.h>

#include <crypto/chacha20.h>
#include <crypto/chacha20poly1305.h>
#include <crypto/ct.h>
#include <crypto/hmac_sha3.h>
#include <crypto/mlkem/mlkem.h>
#include <crypto/mlkem/sampling.h>
#include <crypto/sha3.h>
#include <util/strencodings.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

using namespace flow;
using namespace flow::crypto;

namespace {

/** Key generation, encapsulation and decapsulation of a valid and a forged ciphertext. */
void CheckMlkem768()
{
    using namespace flow::crypto::mlkem;
    std::array<uint8_t, SEED_SIZE> seed;
    std::array<uint8_t, ENCAPSULATION_SEED_SIZE> m;
    Shake256(seed, StringBytes("FlowCoin constant-time test: ML-KEM seed"));
    Shake256(m, StringBytes("FlowCoin constant-time test: ML-KEM m"));

    // Key generation: the seed is secret. The encapsulation key comes out public.
    std::array<uint8_t, ENCAPSULATION_KEY_SIZE> ek;
    std::array<uint8_t, DECAPSULATION_KEY_SIZE> dk;
    Classify(seed.data(), seed.size());
    KeyGenFromSeed(seed, ek, dk);

    // Encapsulation: m is secret, the ciphertext comes out public.
    std::array<uint8_t, CIPHERTEXT_SIZE> ct;
    std::array<uint8_t, SHARED_SECRET_SIZE> sent;
    Classify(m.data(), m.size());
    const bool encapsulated = Encapsulate(ek, m, ct, sent);

    // Decapsulation of the ciphertext and of a forged one: all of dk is
    // treated as secret, and the results must not reveal which ciphertext
    // was valid.
    std::array<uint8_t, CIPHERTEXT_SIZE> forged = ct;
    forged[100] ^= 1;
    std::array<uint8_t, SHARED_SECRET_SIZE> received, rejected;
    Classify(dk.data(), dk.size());
    const bool decapsulated = Decapsulate(dk, ct, received);
    const bool decapsulated_forged = Decapsulate(dk, forged, rejected);

    Declassify(sent.data(), sent.size());
    Declassify(received.data(), received.size());
    Declassify(rejected.data(), rejected.size());
    FLOW_CHECK(encapsulated && decapsulated && decapsulated_forged);
    FLOW_CHECK(received == sent);
    FLOW_CHECK(rejected != sent);
}

/**
 * The packet layer of BIP 324 with the keys and the plaintext secret:
 * FSChaCha20 on the lengths, FSChaCha20Poly1305 on the packets, both
 * rekeyed after two packets, and decryption of a valid and a forged packet.
 * The packets are long enough for the vector kernels to run.
 */
void CheckChaCha20Poly1305()
{
    constexpr size_t PLAIN_SIZE{1000};
    std::array<uint8_t, 32> length_key, packet_key;
    std::array<uint8_t, PLAIN_SIZE> plain;
    std::array<uint8_t, 13> aad;
    Shake256(length_key, StringBytes("FlowCoin constant-time test: length key"));
    Shake256(packet_key, StringBytes("FlowCoin constant-time test: packet key"));
    Shake256(plain, StringBytes("FlowCoin constant-time test: plaintext"));
    Shake256(aad, StringBytes("FlowCoin constant-time test: aad"));
    const std::array<uint8_t, PLAIN_SIZE> expected = plain; // a public copy to compare with
    Classify(length_key.data(), length_key.size());
    Classify(packet_key.data(), packet_key.size());
    Classify(plain.data(), plain.size());

    FSChaCha20 send_length{length_key, 2}, recv_length{length_key, 2};
    FSChaCha20Poly1305 sender{packet_key, 2}, receiver{packet_key, 2};
    const std::span<const uint8_t> header = std::span{plain}.first(1), contents = std::span{plain}.subspan(1);
    bool all_valid = true;
    for (int packet = 0; packet < 5; ++packet) {
        std::array<uint8_t, 3> length, decrypted_length;
        std::array<uint8_t, PLAIN_SIZE + FSChaCha20Poly1305::EXPANSION> cipher;
        send_length.Crypt(std::span{plain}.first(3), length);
        sender.Encrypt(header, contents, aad, cipher);
        // What goes over the wire is public.
        Declassify(length.data(), length.size());
        Declassify(cipher.data(), cipher.size());
        recv_length.Crypt(length, decrypted_length);

        std::array<uint8_t, PLAIN_SIZE> decrypted;
        if (packet == 3) cipher[500] ^= 1;
        const std::span<uint8_t> out{decrypted};
        const bool valid = receiver.Decrypt(cipher, aad, out.first(1), out.subspan(1));
        Declassify(decrypted.data(), decrypted.size());
        Declassify(decrypted_length.data(), decrypted_length.size());
        if (packet == 3) {
            FLOW_CHECK(!valid);
            FLOW_CHECK(std::all_of(decrypted.begin(), decrypted.end(), [](uint8_t b) { return b == 0; }));
        } else {
            all_valid = all_valid && valid;
            FLOW_CHECK(decrypted == expected);
        }
        FLOW_CHECK(std::equal(decrypted_length.begin(), decrypted_length.end(), expected.begin()));
    }
    FLOW_CHECK(all_valid);
}

/**
 * PBKDF2-HMAC-SHA3-512 as the mnemonic seed uses it, with the password and
 * the salt (which holds the passphrase) secret: a password longer than a
 * block, which is hashed first, and a shorter one. Then HMAC-SHA3-256 with
 * a secret key and message.
 */
void CheckHmacSha3()
{
    std::array<uint8_t, 150> long_password;
    std::array<uint8_t, 20> short_password;
    std::array<uint8_t, 40> salt;
    Shake256(long_password, StringBytes("FlowCoin constant-time test: long password"));
    Shake256(short_password, StringBytes("FlowCoin constant-time test: short password"));
    Shake256(salt, StringBytes("FlowCoin constant-time test: salt"));
    // Two blocks of output, computed before anything is marked secret, to compare with.
    std::array<uint8_t, 100> expected_long, expected_short, seed_long, seed_short;
    Pbkdf2HmacSha3_512(long_password, salt, 3, expected_long);
    Pbkdf2HmacSha3_512(short_password, salt, 3, expected_short);

    Classify(long_password.data(), long_password.size());
    Classify(short_password.data(), short_password.size());
    Classify(salt.data(), salt.size());
    Pbkdf2HmacSha3_512(long_password, salt, 3, seed_long);
    Pbkdf2HmacSha3_512(short_password, salt, 3, seed_short);
    Declassify(seed_long.data(), seed_long.size());
    Declassify(seed_short.data(), seed_short.size());
    FLOW_CHECK(seed_long == expected_long);
    FLOW_CHECK(seed_short == expected_short);

    std::array<uint8_t, HMAC_SHA3_256::OUTPUT_SIZE> mac, expected_mac;
    HMAC_SHA3_256{long_password}.Write(salt).Finalize(mac); // key and message are still secret
    Declassify(mac.data(), mac.size());
    Declassify(long_password.data(), long_password.size());
    Declassify(salt.data(), salt.size());
    HMAC_SHA3_256{long_password}.Write(salt).Finalize(expected_mac);
    FLOW_CHECK(mac == expected_mac);
}

} // namespace

FLOW_TEST(constant_time, mlkem768)
{
    // Every kernel back end with every Keccak back end, each at its own
    // batch width; then every width on the default back ends.
    test::ForEachMlkemBackend([] { test::ForEachKeccakBackend(CheckMlkem768); });
    struct RestoreWidth {
        ~RestoreWidth() { mlkem::detail::SetBatchWidthForTesting(0); }
    } restore;
    for (const unsigned width : {1U, 4U, 8U}) {
        mlkem::detail::SetBatchWidthForTesting(width);
        CheckMlkem768();
    }
}

FLOW_TEST(constant_time, chacha20poly1305)
{
    test::ForEachChaCha20Poly1305Backend(CheckChaCha20Poly1305);
}

FLOW_TEST(constant_time, hmac_sha3)
{
    test::ForEachKeccakBackend(CheckHmacSha3);
}
