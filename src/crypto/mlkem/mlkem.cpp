// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// ML-KEM-768 following FIPS 203. This file holds the key-encapsulation
// mechanism (sections 6 and 7); the rest of the library follows the
// standard's structure:
//
//   params.h            the parameter set (section 8) and the byte layouts
//   field.h             arithmetic mod q and the NTT constants
//   poly.h              polynomials, vectors and matrices
//   ntt.h, .cpp         NTT, NTT^-1 and products in the NTT domain (section 4.3)
//   encoding.h, .cpp    Compress, Decompress, ByteEncode, ByteDecode (section 4.2.1)
//   sampling.h, .cpp    SampleNTT, SamplePolyCBD, the matrix and the noise (section 4.2.2)
//   hash.h              H, J and G (section 4.1)
//   kpke.h, .cpp        K-PKE (section 5)
//
// The kernels of ntt, encoding and sampling have one implementation per
// back end, all with the same results; the active one is chosen at run
// time from the CPU features:
//
//   backend.h, .cpp     the back ends and their selection
//   avx2.h              AVX2 helpers, for the *_avx2.cpp files only
//   *_avx2.cpp          the AVX2 kernels, the only files built with -mavx2
//
// Secret data is handled in constant time: no branch and no memory address
// depends on it. The unit tests check this under valgrind, see ct.h.

#include <crypto/mlkem/mlkem.h>

#include <crypto/cleanse.h>
#include <crypto/ct.h>
#include <crypto/mlkem/encoding.h>
#include <crypto/mlkem/hash.h>
#include <crypto/mlkem/kpke.h>
#include <crypto/mlkem/params.h>

#include <algorithm>
#include <cstring>

namespace flow::crypto::mlkem {

using namespace detail;

void KeyGenFromSeed(std::span<const uint8_t, SEED_SIZE> seed,
                    std::span<uint8_t, ENCAPSULATION_KEY_SIZE> encapsulation_key,
                    std::span<uint8_t, DECAPSULATION_KEY_SIZE> decapsulation_key) noexcept
{
    // ML-KEM.KeyGen_internal (algorithm 16): dk = dk_PKE || ek || H(ek) || z.
    const uint8_t* d = seed.data();
    const uint8_t* z = seed.data() + SYM_SIZE;
    uint8_t* dk = decapsulation_key.data();
    PkeKeyGen(d, encapsulation_key.data(), dk);
    Declassify(encapsulation_key.data(), ENCAPSULATION_KEY_SIZE); // the public key
    std::memcpy(dk + DK_EK_OFFSET, encapsulation_key.data(), ENCAPSULATION_KEY_SIZE);
    HashH(encapsulation_key, dk + DK_HASH_OFFSET);
    std::memcpy(dk + DK_Z_OFFSET, z, SYM_SIZE);
}

bool Encapsulate(std::span<const uint8_t, ENCAPSULATION_KEY_SIZE> encapsulation_key,
                 std::span<const uint8_t, ENCAPSULATION_SEED_SIZE> m,
                 std::span<uint8_t, CIPHERTEXT_SIZE> ciphertext,
                 std::span<uint8_t, SHARED_SECRET_SIZE> shared_secret) noexcept
{
    if (!CheckEncapsulationKey(encapsulation_key)) {
        std::ranges::fill(ciphertext, 0);
        std::ranges::fill(shared_secret, 0);
        return false;
    }

    // ML-KEM.Encaps_internal (algorithm 17): (K, r) = G(m || H(ek)).
    uint8_t ek_hash[SYM_SIZE];
    HashH(encapsulation_key, ek_hash);
    uint8_t key_and_r[2 * SYM_SIZE];
    HashG(m, ek_hash, key_and_r);
    PkeEncrypt(encapsulation_key.data(), m.data(), key_and_r + SYM_SIZE, ciphertext.data());
    std::memcpy(shared_secret.data(), key_and_r, SYM_SIZE);
    MemoryCleanse(key_and_r, sizeof(key_and_r));
    Declassify(ciphertext.data(), CIPHERTEXT_SIZE); // sent in the clear
    return true;
}

bool Decapsulate(std::span<const uint8_t, DECAPSULATION_KEY_SIZE> decapsulation_key,
                 std::span<const uint8_t, CIPHERTEXT_SIZE> ciphertext,
                 std::span<uint8_t, SHARED_SECRET_SIZE> shared_secret) noexcept
{
    const uint8_t* dk = decapsulation_key.data();
    // The encapsulation key and its hash are public, however the caller
    // treats the rest of dk.
    Declassify(dk + DK_EK_OFFSET, ENCAPSULATION_KEY_SIZE + SYM_SIZE);
    if (!CheckDecapsulationKey(decapsulation_key)) {
        std::ranges::fill(shared_secret, 0);
        return false;
    }

    struct Work {
        uint8_t m[SYM_SIZE];
        uint8_t key_and_r[2 * SYM_SIZE];
        uint8_t rejection_key[SYM_SIZE];
        uint8_t reencrypted[CIPHERTEXT_SIZE];
        ~Work() { MemoryCleanse(this, sizeof(*this)); }
    } work;

    // ML-KEM.Decaps_internal (algorithm 18).
    PkeDecrypt(dk, ciphertext.data(), work.m);
    HashG(work.m, {dk + DK_HASH_OFFSET, SYM_SIZE}, work.key_and_r);       // (K', r') = G(m' || h)
    HashJ({dk + DK_Z_OFFSET, SYM_SIZE}, ciphertext, work.rejection_key);  // K-bar = J(z || c)
    PkeEncrypt(dk + DK_EK_OFFSET, work.m, work.key_and_r + SYM_SIZE, work.reencrypted);
    // K' if the ciphertext re-encrypts to itself, K-bar otherwise, without
    // branching on which.
    const uint8_t same = ConstantTimeEqualMask(ciphertext.data(), work.reencrypted, CIPHERTEXT_SIZE);
    ConstantTimeSelect(work.rejection_key, work.key_and_r, SYM_SIZE, same);
    std::memcpy(shared_secret.data(), work.rejection_key, SYM_SIZE);
    return true;
}

bool CheckEncapsulationKey(std::span<const uint8_t, ENCAPSULATION_KEY_SIZE> encapsulation_key) noexcept
{
    bool reduced = true;
    for (size_t i = 0; i < K; ++i) reduced &= IsReducedPoly12(encapsulation_key.data() + i * POLY_BYTES);
    return reduced;
}

bool CheckDecapsulationKey(std::span<const uint8_t, DECAPSULATION_KEY_SIZE> decapsulation_key) noexcept
{
    uint8_t ek_hash[SYM_SIZE];
    HashH(decapsulation_key.subspan<DK_EK_OFFSET, ENCAPSULATION_KEY_SIZE>(), ek_hash);
    return ConstantTimeEqualMask(ek_hash, decapsulation_key.data() + DK_HASH_OFFSET, SYM_SIZE) != 0;
}

} // namespace flow::crypto::mlkem
