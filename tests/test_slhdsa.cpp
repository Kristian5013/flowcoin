// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// test_slhdsa — SLH-DSA-SHAKE-128s: ACVP internal KAT (keyGen, sigGen det /
// hedged), roundtrip + tamper, batch-vs-scalar byte identity, and (when
// refs/slhdsasa-c is present) byte cross-checks against the reference.

#include "slh-dsa-shake-128s/slhdsa.h"
#include "kat_slhdsa.h"

#include <cstdio>
#include <cstring>

#ifdef FLOWCOIN_HAVE_SLHDSASA
extern "C" {
#include "slh_dsa.h"
}
#endif

static int failures = 0;

static void check(bool ok, const char* what)
{
    if (!ok) {
        std::printf("FAIL: %s\n", what);
        failures++;
    }
}

static size_t hlen(const char* s)
{
    size_t n = 0;
    while (s[n]) n++;
    return n / 2;
}

static void unhex(const char* hex, uint8_t* out)
{
    auto d = [](char c) {
        return uint8_t(c <= '9' ? c - '0' : (c <= 'F' ? c - 'A' + 10 : c - 'a' + 10));
    };
    for (size_t i = 0; i < hlen(hex); i++)
        out[i] = uint8_t(d(hex[2 * i]) << 4 | d(hex[2 * i + 1]));
}

// Deterministic PRNG (xorshift64*) for fuzz/cross-check inputs.
struct rng64 {
    uint64_t s;
    explicit rng64(uint64_t seed) : s(seed ? seed : 1) {}
    uint64_t next()
    {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        return s * 0x2545F4914F6CDD1DULL;
    }
    uint8_t byte() { return uint8_t(next() >> 33); }
};

int main()
{
    /* ---- 1) keyGen KAT ---- */
    {
        int bad = 0;
        for (const kat_keygen* t = KAT_KEYGEN; t != KAT_KEYGEN + KAT_N(KAT_KEYGEN); t++) {
            uint8_t seed[SLHDSA_SEED_SIZE], sk[SLHDSA_SK_SIZE], pk[SLHDSA_PK_SIZE];
            uint8_t esk[SLHDSA_SK_SIZE], epk[SLHDSA_PK_SIZE];
            unhex(t->skSeed, seed);
            unhex(t->skPrf, seed + SLHDSA_N);
            unhex(t->pkSeed, seed + 2 * SLHDSA_N);
            unhex(t->sk, esk);
            unhex(t->pk, epk);
            slhdsa_keygen(sk, pk, seed);
            if (std::memcmp(sk, esk, SLHDSA_SK_SIZE) || std::memcmp(pk, epk, SLHDSA_PK_SIZE))
                bad++;
        }
        check(bad == 0, "keyGen KAT (sk + pk byte-exact)");
    }

    /* ---- 2) sigGen KAT: deterministic (addrnd = NULL) ---- */
    {
        int bad = 0, vbad = 0;
        for (const kat_sig* t = KAT_SIGDET; t != KAT_SIGDET + KAT_N(KAT_SIGDET); t++) {
            uint8_t m[8192], sk[SLHDSA_SK_SIZE], pk[SLHDSA_PK_SIZE], sig[SLHDSA_SIG_SIZE],
                esig[SLHDSA_SIG_SIZE];
            size_t ml = hlen(t->message);
            unhex(t->message, m);
            unhex(t->sk, sk);
            unhex(t->pk, pk);
            unhex(t->signature, esig);
            slhdsa_sign(sig, sk, m, ml, nullptr);
            if (std::memcmp(sig, esig, SLHDSA_SIG_SIZE)) bad++;
            if (!slhdsa_verify(pk, m, ml, sig)) vbad++;
        }
        check(bad == 0, "sigGen det KAT (signature byte-exact)");
        check(vbad == 0, "sigGen det verify");
    }

    /* ---- 3) sigGen KAT: hedged (explicit additionalRandomness) ---- */
    {
        int bad = 0, vbad = 0;
        for (const kat_sig* t = KAT_SIGHEDGED;
             t != KAT_SIGHEDGED + KAT_N(KAT_SIGHEDGED); t++) {
            uint8_t m[8192], sk[SLHDSA_SK_SIZE], pk[SLHDSA_PK_SIZE], sig[SLHDSA_SIG_SIZE],
                esig[SLHDSA_SIG_SIZE], addrnd[SLHDSA_N];
            size_t ml = hlen(t->message);
            unhex(t->message, m);
            unhex(t->sk, sk);
            unhex(t->pk, pk);
            unhex(t->signature, esig);
            unhex(t->addrnd, addrnd);
            slhdsa_sign(sig, sk, m, ml, addrnd);
            if (std::memcmp(sig, esig, SLHDSA_SIG_SIZE)) bad++;
            if (!slhdsa_verify(pk, m, ml, sig)) vbad++;
        }
        check(bad == 0, "sigGen hedged KAT (signature byte-exact)");
        check(vbad == 0, "sigGen hedged verify");
    }

    /* ---- 4) roundtrip + tamper ---- */
    {
        rng64 g(20261208);
        uint8_t seed[SLHDSA_SEED_SIZE], sk[SLHDSA_SK_SIZE], pk[SLHDSA_PK_SIZE];
        uint8_t m[512], sig[SLHDSA_SIG_SIZE], sig2[SLHDSA_SIG_SIZE];
        for (int i = 0; i < SLHDSA_SEED_SIZE; i++) seed[i] = g.byte();
        slhdsa_keygen(sk, pk, seed);
        size_t ml = 1 + g.next() % 512;
        for (size_t i = 0; i < ml; i++) m[i] = g.byte();
        slhdsa_sign(sig, sk, m, ml, nullptr);
        check(slhdsa_verify(pk, m, ml, sig), "roundtrip verify");
        std::memcpy(sig2, sig, SLHDSA_SIG_SIZE);
        sig2[ml % SLHDSA_SIG_SIZE] ^= 0x80;
        check(!slhdsa_verify(pk, m, ml, sig2), "tampered sig rejected");
        m[0] ^= 0xFF;
        check(!slhdsa_verify(pk, m, ml, sig), "tampered message rejected");
        uint8_t pk2[SLHDSA_PK_SIZE];
        std::memcpy(pk2, pk, SLHDSA_PK_SIZE);
        pk2[0] ^= 0x01;
        check(!slhdsa_verify(pk2, m, ml, sig), "wrong pk rejected");
    }

    /* ---- 5) batch vs scalar byte identity (fuzz) ---- */
    {
        rng64 g(777);
        uint8_t seed[SLHDSA_SEED_SIZE], sk[SLHDSA_SK_SIZE], pk[SLHDSA_PK_SIZE];
        uint8_t m[600], addrnd[SLHDSA_N], sigA[SLHDSA_SIG_SIZE], sigB[SLHDSA_SIG_SIZE];
        for (int it = 0; it < 8; it++) {
            for (int i = 0; i < SLHDSA_SEED_SIZE; i++) seed[i] = g.byte();
            for (int i = 0; i < SLHDSA_N; i++) addrnd[i] = g.byte();
            size_t ml = 1 + g.next() % 600;
            for (size_t i = 0; i < ml; i++) m[i] = g.byte();
            slhdsa_keygen(sk, pk, seed);
            const uint8_t* ar = (it & 1) ? addrnd : nullptr;
            slhdsa_use_batch(1);
            slhdsa_sign(sigA, sk, m, ml, ar);
            slhdsa_use_batch(0);
            slhdsa_sign(sigB, sk, m, ml, ar);
            slhdsa_use_batch(1);
            check(std::memcmp(sigA, sigB, SLHDSA_SIG_SIZE) == 0,
                  "batch == scalar signature");
            check(slhdsa_verify(pk, m, ml, sigA), "batch verify");
        }
    }

    /* ---- 6) cross-check vs the slhdsasa-c reference ---- */
#ifdef FLOWCOIN_HAVE_SLHDSASA
    {
        rng64 g(31337);
        uint8_t seed[SLHDSA_SEED_SIZE], sk[SLHDSA_SK_SIZE], pk[SLHDSA_PK_SIZE],
            m[700], addrnd[SLHDSA_N], sig[SLHDSA_SIG_SIZE], esig[SLHDSA_SIG_SIZE],
            rsk[SLHDSA_SK_SIZE], rpk[SLHDSA_PK_SIZE];
        for (int it = 0; it < 5; it++) {
            for (int i = 0; i < SLHDSA_SEED_SIZE; i++) seed[i] = g.byte();
            for (int i = 0; i < SLHDSA_N; i++) addrnd[i] = g.byte();
            size_t ml = 1 + g.next() % 700;
            for (size_t i = 0; i < ml; i++) m[i] = g.byte();
            const uint8_t* ar = (it & 1) ? addrnd : nullptr;
            slh_keygen_internal(rsk, rpk, seed, seed + SLHDSA_N, seed + 2 * SLHDSA_N,
                                &slh_dsa_shake_128s);
            slhdsa_keygen(sk, pk, seed);
            check(std::memcmp(sk, rsk, SLHDSA_SK_SIZE) == 0 &&
                      std::memcmp(pk, rpk, SLHDSA_PK_SIZE) == 0,
                  "reference keygen byte-equal");
            slh_sign_internal(esig, m, ml, rsk, ar, &slh_dsa_shake_128s);
            slhdsa_sign(sig, sk, m, ml, ar);
            check(std::memcmp(sig, esig, SLHDSA_SIG_SIZE) == 0,
                  "reference signature byte-equal");
            check(slh_verify_internal(m, ml, sig, SLHDSA_SIG_SIZE, rpk,
                                      &slh_dsa_shake_128s) == 1,
                  "reference verifies ours");
            check(slhdsa_verify(rpk, m, ml, esig), "ours verifies reference");
        }
    }
#else
    std::printf("(slhdsasa-c reference absent — cross-checks skipped)\n");
#endif

    if (failures == 0) std::printf("test_slhdsa: all checks passed\n");
    else std::printf("test_slhdsa: %d failure(s)\n", failures);
    return failures ? 1 : 0;
}