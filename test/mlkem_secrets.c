// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

// Checks that ML-KEM gives nothing of its secrets away by what it does
// with them: that no jump and no address of memory depends on a secret.
//
// The program is run by Valgrind. It marks the secrets as undefined;
// Memcheck follows an undefined value through all that is computed from
// it, and reports where one decides a jump or serves as an address. So
// the test is whether
//
//     valgrind --error-exitcode=1 mlkem_secrets
//
// succeeds, and the program on its own checks nothing.
//
// What a computation makes public is marked as defined at that point. That
// is the reason for this file to be mlkem.c with a program after it, as
// mlkem_parts_tests.c is: the seed of the matrix is derived from a secret
// together with the seed of the noise, and it is public. The matrix is
// sampled from it by rejection, with jumps and addresses that depend on it
// everywhere. So key generation is run in the two steps that it is made
// of, and the seed of the matrix is marked in between.
#define mlkem_keygen mlkem_secrets_keygen
#define mlkem_encaps mlkem_secrets_encaps
#define mlkem_decaps mlkem_secrets_decaps

#include "mlkem.c"

#include <stdio.h>
#include <valgrind/memcheck.h>

static void mark_secret(void *bytes, size_t len)
{
    VALGRIND_MAKE_MEM_UNDEFINED(bytes, len);
}

static void mark_public(void *bytes, size_t len)
{
    VALGRIND_MAKE_MEM_DEFINED(bytes, len);
}

// Runs the three operations with their secrets marked and returns whether
// they gave what they give without the marks.
static bool run(void)
{
    uint8_t seed[MLKEM_SEED_BYTES];
    uint8_t random[MLKEM_RANDOM_BYTES];
    uint8_t ek[MLKEM_ENCAPSULATION_KEY_BYTES];
    uint8_t dk[MLKEM_DECAPSULATION_KEY_BYTES];
    uint8_t ciphertext[MLKEM_CIPHERTEXT_BYTES];
    uint8_t secret[MLKEM_SHARED_SECRET_BYTES];
    uint8_t rejection[MLKEM_SHARED_SECRET_BYTES];
    uint8_t input[MLKEM_SYM_BYTES + MLKEM_CIPHERTEXT_BYTES];
    uint8_t seeds[2 * MLKEM_SYM_BYTES];
    uint8_t ek_marked[MLKEM_ENCAPSULATION_KEY_BYTES];
    uint8_t dk_marked[MLKEM_DECAPSULATION_KEY_BYTES];
    uint8_t ciphertext_marked[MLKEM_CIPHERTEXT_BYTES];
    uint8_t secret_marked[MLKEM_SHARED_SECRET_BYTES];
    bool same = true;

    for (size_t i = 0; i < sizeof seed; i++) {
        seed[i] = (uint8_t)(167 * i + 13);
    }
    for (size_t i = 0; i < sizeof random; i++) {
        random[i] = (uint8_t)(167 * (i + sizeof seed) + 13);
    }
    mlkem_keygen(ek, dk, seed);
    same &= mlkem_encaps(ciphertext, secret, ek, random);

    // Key generation. d is secret, and of what is derived from it the seed
    // of the noise is too (algorithm 13, line 1). Of the keys of K-PKE the
    // one that encrypts is public.
    memcpy(input, seed, MLKEM_SYM_BYTES);
    input[MLKEM_SYM_BYTES] = MLKEM_K;
    mark_secret(input, MLKEM_SYM_BYTES);
    sha3_512(seeds, input, MLKEM_SYM_BYTES + 1);
    mark_public(seeds, MLKEM_SYM_BYTES);
    mlkem_pke_keygen(ek_marked, dk_marked, seeds, seeds + MLKEM_SYM_BYTES);
    mark_public(ek_marked, sizeof ek_marked);
    mark_public(dk_marked, MLKEM_VECTOR_BYTES);
    same &= memcmp(ek_marked, ek, sizeof ek) == 0;
    same &= memcmp(dk_marked, dk, MLKEM_VECTOR_BYTES) == 0;

    // Encapsulation. The random bytes are the message, which is secret
    // with all that follows from it until the ciphertext is complete.
    mark_secret(random, sizeof random);
    same &= mlkem_encaps_work(ciphertext_marked, secret_marked, ek, random);
    mark_public(random, sizeof random);
    mark_public(ciphertext_marked, sizeof ciphertext_marked);
    mark_public(secret_marked, sizeof secret_marked);
    same &= memcmp(ciphertext_marked, ciphertext, sizeof ciphertext) == 0;
    same &= memcmp(secret_marked, secret, sizeof secret) == 0;

    // Decapsulation. Of the key, the numbers of the secret and z are
    // secret; the encapsulation key and its hash, which it holds between
    // them, are not, and neither is the ciphertext. Whether the ciphertext
    // is what its message encrypts to is secret: once it is, and once a
    // bit of it has been changed.
    memcpy(dk_marked, dk, sizeof dk);
    mark_secret(dk_marked, MLKEM_VECTOR_BYTES);
    mark_secret(dk_marked + MLKEM_DK_Z, MLKEM_SYM_BYTES);
    mlkem_decaps_work(secret_marked, dk_marked, ciphertext);
    mark_public(secret_marked, sizeof secret_marked);
    same &= memcmp(secret_marked, secret, sizeof secret) == 0;

    ciphertext[0] ^= 1;
    mlkem_decaps_work(secret_marked, dk_marked, ciphertext);
    mark_public(secret_marked, sizeof secret_marked);
    memcpy(input, dk + MLKEM_DK_Z, MLKEM_SYM_BYTES);
    memcpy(input + MLKEM_SYM_BYTES, ciphertext, sizeof ciphertext);
    shake256(rejection, sizeof rejection, input, sizeof input);
    same &= memcmp(secret_marked, rejection, sizeof rejection) == 0;
    return same;
}

int main(void)
{
    static const struct {
        const char *name;
        unsigned features;
    } levels[] = {
        {"portable", 0},
        {"avx2", CPU_AVX2},
        {"avx512", CPU_AVX2 | CPU_AVX512},
    };
    bool same = true;

    if (!RUNNING_ON_VALGRIND) {
        printf("mlkem_secrets checks nothing unless Valgrind runs it\n");
        return 1;
    }
    cpu_limit(~0u);
    // Of the processor that Valgrind presents, which need not have all
    // that the real one has.
    const unsigned supported = cpu_features();

    for (size_t l = 0; l < sizeof levels / sizeof levels[0]; l++) {
        if ((levels[l].features & supported) != levels[l].features) {
            printf("skip %s: not supported by this processor\n", levels[l].name);
            continue;
        }
        cpu_limit(levels[l].features);
        const bool level = run();

        printf("%s mlkem_secrets [%s]\n", level ? "ok  " : "FAIL", levels[l].name);
        same &= level;
    }
    return same ? 0 : 1;
}
