// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// test_mlkem — ML-KEM-768: ACVP internal KAT (keyGen, encapDecap valid +
// modified), roundtrip, tamper, and (when refs/pqclean is present) byte
// cross-checks against the PQClean reference.

#include "ml-kem-768/mlkem.h"
#include "kat_mlkem.h"

#include <cstdio>
#include <cstring>

#ifdef FLOWCOIN_HAVE_MLKEM
extern "C" {
#include "kem.h"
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
        for (const kat_mlkem_keygen* t = KAT_MLKEM_KEYGEN;
             t != KAT_MLKEM_KEYGEN + KAT_N(KAT_MLKEM_KEYGEN); t++) {
            uint8_t coins[MLKEM768_COINS_SIZE], ek[MLKEM768_PK_SIZE],
                dk[MLKEM768_SK_SIZE], eek[MLKEM768_PK_SIZE], edk[MLKEM768_SK_SIZE];
            unhex(t->d, coins);
            unhex(t->z, coins + 32);
            unhex(t->ek, eek);
            unhex(t->dk, edk);
            mlkem_keygen(ek, dk, coins);
            if (std::memcmp(ek, eek, MLKEM768_PK_SIZE) ||
                std::memcmp(dk, edk, MLKEM768_SK_SIZE))
                bad++;
        }
        check(bad == 0, "keyGen KAT (ek + dk byte-exact)");
    }

    /* ---- 2) encap/decap KAT (tgId 2, valid) ---- */
    {
        int bad = 0, vbad = 0;
        for (const kat_mlkem_encap* t = KAT_MLKEM_ENCAP;
             t != KAT_MLKEM_ENCAP + KAT_N(KAT_MLKEM_ENCAP); t++) {
            uint8_t m[32], ek[MLKEM768_PK_SIZE], dk[MLKEM768_SK_SIZE],
                ct[MLKEM768_CT_SIZE], ss[MLKEM768_SS_SIZE],
                ect[MLKEM768_CT_SIZE], esk[MLKEM768_SS_SIZE];
            unhex(t->m, m);
            unhex(t->ek, ek);
            unhex(t->dk, dk);
            unhex(t->c, ect);
            unhex(t->k, esk);
            mlkem_encaps(ct, ss, ek, m);
            if (std::memcmp(ct, ect, MLKEM768_CT_SIZE) ||
                std::memcmp(ss, esk, MLKEM768_SS_SIZE))
                bad++;
            mlkem_decaps(ss, dk, ect);
            if (std::memcmp(ss, esk, MLKEM768_SS_SIZE))
                vbad++;
        }
        check(bad == 0, "encap KAT (ct + ss byte-exact)");
        check(vbad == 0, "decap KAT (ss byte-exact)");
    }

    /* ---- 3) fail-group KAT (tgId 5: valid + modified ciphertext) ---- */
    {
        int bad = 0;
        for (const kat_mlkem_fail* t = KAT_MLKEM_FAIL;
             t != KAT_MLKEM_FAIL + KAT_N(KAT_MLKEM_FAIL); t++) {
            uint8_t dk[MLKEM768_SK_SIZE], ct[MLKEM768_CT_SIZE],
                ss[MLKEM768_SS_SIZE], esk[MLKEM768_SS_SIZE];
            unhex(t->dk, dk);
            unhex(t->c, ct);
            unhex(t->k, esk);
            mlkem_decaps(ss, dk, ct);
            if (std::memcmp(ss, esk, MLKEM768_SS_SIZE))
                bad++;
        }
        check(bad == 0, "fail-group decap KAT (implicit rejection)");
    }

    /* ---- 4) roundtrip ---- */
    {
        rng64 g(20261208);
        uint8_t coins[MLKEM768_COINS_SIZE], coin[32], ek[MLKEM768_PK_SIZE],
            dk[MLKEM768_SK_SIZE], ct[MLKEM768_CT_SIZE], ss[MLKEM768_SS_SIZE],
            ss2[MLKEM768_SS_SIZE];
        for (int i = 0; i < MLKEM768_COINS_SIZE; i++) coins[i] = g.byte();
        for (int i = 0; i < 32; i++) coin[i] = g.byte();
        mlkem_keygen(ek, dk, coins);
        mlkem_encaps(ct, ss, ek, coin);
        mlkem_decaps(ss2, dk, ct);
        check(std::memcmp(ss, ss2, MLKEM768_SS_SIZE) == 0, "roundtrip encaps/decaps");
    }

    /* ---- 5) tamper ---- */
    {
        rng64 g(777);
        uint8_t coins[MLKEM768_COINS_SIZE], coin[32], coin2[32],
            ek[MLKEM768_PK_SIZE], dk[MLKEM768_SK_SIZE],
            ct[MLKEM768_CT_SIZE], ct2[MLKEM768_CT_SIZE],
            ss[MLKEM768_SS_SIZE], ss_t[MLKEM768_SS_SIZE];
        for (int i = 0; i < MLKEM768_COINS_SIZE; i++) coins[i] = g.byte();
        for (int i = 0; i < 32; i++) { coin[i] = g.byte(); coin2[i] = g.byte(); }
        mlkem_keygen(ek, dk, coins);
        mlkem_encaps(ct, ss, ek, coin);
        mlkem_encaps(ct2, ss_t, ek, coin2);
        check(std::memcmp(ct, ct2, MLKEM768_CT_SIZE) != 0,
              "different coin → different ct");
        ct[0] ^= 0x80;
        mlkem_decaps(ss_t, dk, ct);
        check(std::memcmp(ss_t, ss, MLKEM768_SS_SIZE) != 0,
              "tampered ct → implicit-rejection ss");
    }

    /* ---- 6) cross-check vs the PQClean reference ---- */
#ifdef FLOWCOIN_HAVE_MLKEM
    {
        rng64 g(31337);
        uint8_t coins[MLKEM768_COINS_SIZE], coin[32],
                ek[MLKEM768_PK_SIZE], dk[MLKEM768_SK_SIZE],
                ct[MLKEM768_CT_SIZE], ss[MLKEM768_SS_SIZE],
                rek[MLKEM768_PK_SIZE], rdk[MLKEM768_SK_SIZE],
                rct[MLKEM768_CT_SIZE], rss[MLKEM768_SS_SIZE], rss2[MLKEM768_SS_SIZE];
        for (int it = 0; it < 5; it++) {
            for (int i = 0; i < MLKEM768_COINS_SIZE; i++) coins[i] = g.byte();
            for (int i = 0; i < 32; i++) coin[i] = g.byte();
            PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand(rek, rdk, coins);
            mlkem_keygen(ek, dk, coins);
            check(std::memcmp(ek, rek, MLKEM768_PK_SIZE) == 0 &&
                      std::memcmp(dk, rdk, MLKEM768_SK_SIZE) == 0,
                  "reference keygen byte-equal");
            PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand(rct, rss, rek, coin);
            mlkem_encaps(ct, ss, ek, coin);
            check(std::memcmp(ct, rct, MLKEM768_CT_SIZE) == 0 &&
                      std::memcmp(ss, rss, MLKEM768_SS_SIZE) == 0,
                  "reference encaps byte-equal");
            PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(rss2, rct, rdk);
            mlkem_decaps(ss, dk, ct);
            check(std::memcmp(ss, rss2, MLKEM768_SS_SIZE) == 0,
                  "reference decap byte-equal");
        }
    }
#else
    std::printf("(pqclean reference absent — cross-checks skipped)\n");
#endif

    if (failures == 0) std::printf("test_mlkem: all checks passed\n");
    else std::printf("test_mlkem: %d failure(s)\n", failures);
    return failures ? 1 : 0;
}