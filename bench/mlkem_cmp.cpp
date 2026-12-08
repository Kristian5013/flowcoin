// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// bench_mlkem — ML-KEM-768 keygen/encaps/decaps throughput: ours vs the
// PQClean clean reference, on the same coins. Manual run (not ctest).

#include "ml-kem-768/mlkem.h"

extern "C" {
#include "kem.h"
}

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>

static double now_ms()
{
    using clock = std::chrono::steady_clock;
    static auto t0 = clock::now();
    return std::chrono::duration<double, std::milli>(clock::now() - t0).count();
}

int main(int argc, char** argv)
{
    const int iters = argc > 1 ? std::atoi(argv[1]) : 2000;

    uint8_t coins[MLKEM768_COINS_SIZE], coin[32];
    for (int i = 0; i < MLKEM768_COINS_SIZE; i++) coins[i] = uint8_t(i * 37 + 11);
    for (int i = 0; i < 32; i++) coin[i] = uint8_t(i * 91 + 5);

    uint8_t ek[MLKEM768_PK_SIZE], dk[MLKEM768_SK_SIZE], ct[MLKEM768_CT_SIZE],
        ss[MLKEM768_SS_SIZE];
    mlkem_keygen(ek, dk, coins);
    mlkem_encaps(ct, ss, ek, coin);

    double t;
    // Ours.
    t = now_ms();
    for (int i = 0; i < iters; i++) mlkem_keygen(ek, dk, coins);
    double ok = (now_ms() - t) / iters;
    t = now_ms();
    for (int i = 0; i < iters; i++) mlkem_encaps(ct, ss, ek, coin);
    double oe = (now_ms() - t) / iters;
    t = now_ms();
    for (int i = 0; i < iters; i++) mlkem_decaps(ss, dk, ct);
    double od = (now_ms() - t) / iters;

    // Reference (same coins).
    uint8_t rek[MLKEM768_PK_SIZE], rdk[MLKEM768_SK_SIZE];
    t = now_ms();
    for (int i = 0; i < iters; i++)
        PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand(rek, rdk, coins);
    double rk = (now_ms() - t) / iters;
    t = now_ms();
    for (int i = 0; i < iters; i++)
        PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand(ct, ss, rek, coin);
    double re = (now_ms() - t) / iters;
    t = now_ms();
    for (int i = 0; i < iters; i++)
        PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(ss, ct, rdk);
    double rd = (now_ms() - t) / iters;

    std::printf("%-12s %10s %10s %10s   (us/op, %d iters)\n",
                "column", "keygen", "encaps", "decaps", iters);
    std::printf("%-12s %10.1f %10.1f %10.1f\n", "ours", ok * 1000, oe * 1000, od * 1000);
    std::printf("%-12s %10.1f %10.1f %10.1f\n", "pqclean-ref", rk * 1000, re * 1000, rd * 1000);
    std::printf("ours vs ref: keygen %.2fx / encaps %.2fx / decaps %.2fx\n",
                rk / ok, re / oe, rd / od);
    return 0;
}