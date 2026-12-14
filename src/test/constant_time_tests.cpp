// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Constant-time tests. Each test marks the secret inputs of an operation
// with Classify (src/crypto/ct.h) and runs it. In a build configured with
// -DFLOWCOIN_CT_VALGRIND=ON, ctest runs these tests under valgrind, which
// then reports every branch and memory access that depends on a secret. In
// other builds they only check that the operations work.

#include <test/util/framework.h>
#include <test/util/keccak_backends.h>
#include <test/util/mlkem_backends.h>

#include <crypto/ct.h>
#include <crypto/mlkem/mlkem.h>
#include <crypto/mlkem/sampling.h>
#include <crypto/sha3.h>
#include <util/strencodings.h>

#include <array>
#include <cstdint>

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
