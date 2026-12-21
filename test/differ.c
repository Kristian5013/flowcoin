// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

// A second opinion from OpenSSL. Random inputs go to the code here and to
// OpenSSL's ML-KEM-1024 and SLH-DSA-SHAKE-256s, and what the two return has
// to be the same bytes. Each also has to judge what the other made, and
// what was damaged, as the other does.
//
// The known answers of the tests are from NIST and from transcriptions of
// the standards, for inputs that were chosen. These inputs nobody chose:
// they are a stream of SHAKE256 from a seed, so a run can be had again.
//
// Usage: differ [SEED [ML-KEM-CASES [SLH-DSA-CASES]]]

#include "bytes.h"
#include "keccak.h"
#include "mlkem.h"
#include "slhdsa.h"

#include <assert.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char MLKEM[] = "ML-KEM-1024";
static const char SLHDSA[] = "SLH-DSA-SHAKE-256s";

static struct keccak stream;
static unsigned long failed_cases;

static void random_bytes(uint8_t *out, size_t len)
{
    keccak_squeeze(&stream, out, len);
}

static size_t random_below(size_t bound)
{
    uint8_t bytes[8];

    random_bytes(bytes, sizeof bytes);
    return (size_t)(load64_le(bytes) % bound);
}

static uint8_t random_bit(void)
{
    return (uint8_t)(1 << random_below(8));
}

// Reports what the two sides disagree on in a case, or agree on wrongly, and
// counts the case, once however much it is.
static void expect(bool holds, const char *algorithm, unsigned long number, const char *what)
{
    static const char *last_algorithm;
    static unsigned long last_number;

    if (!holds) {
        printf("%s, case %lu: %s\n", algorithm, number, what);
        if (algorithm != last_algorithm || number != last_number) {
            failed_cases++;
        }
        last_algorithm = algorithm;
        last_number = number;
    }
}

// What OpenSSL is asked for here it is able to do, so anything else ends
// the run.
static void must(bool done, const char *what)
{
    if (!done) {
        fprintf(stderr, "OpenSSL: %s failed\n", what);
        ERR_print_errors_fp(stderr);
        exit(2);
    }
}

// OpenSSL takes the bytes of a parameter through a pointer that is not
// const, so each is copied before it is handed over. This is the longest.
enum : size_t { PARAMETER_MAX = MLKEM_DECAPSULATION_KEY_BYTES };

// The key pair that OpenSSL generates from a seed.
static EVP_PKEY *openssl_generate(const char *algorithm, const char *parameter,
                                  const uint8_t *seed, size_t len)
{
    EVP_PKEY_CTX *context = EVP_PKEY_CTX_new_from_name(nullptr, algorithm, nullptr);
    EVP_PKEY *key = nullptr;
    uint8_t copy[PARAMETER_MAX];
    OSSL_PARAM parameters[2];

    assert(len <= sizeof copy);
    memcpy(copy, seed, len);
    parameters[0] = OSSL_PARAM_construct_octet_string(parameter, copy, len);
    parameters[1] = OSSL_PARAM_construct_end();
    must(context != nullptr && EVP_PKEY_keygen_init(context) == 1 &&
             EVP_PKEY_CTX_set_params(context, parameters) == 1 &&
             EVP_PKEY_generate(context, &key) == 1,
         "the generation of a key pair");
    EVP_PKEY_CTX_free(context);
    return key;
}

// A key from its bytes, or null if OpenSSL refuses them.
static EVP_PKEY *openssl_import(const char *algorithm, const char *parameter, int selection,
                                const uint8_t *bytes, size_t len)
{
    EVP_PKEY_CTX *context = EVP_PKEY_CTX_new_from_name(nullptr, algorithm, nullptr);
    EVP_PKEY *key = nullptr;
    uint8_t copy[PARAMETER_MAX];
    OSSL_PARAM parameters[2];

    assert(len <= sizeof copy);
    memcpy(copy, bytes, len);
    parameters[0] = OSSL_PARAM_construct_octet_string(parameter, copy, len);
    parameters[1] = OSSL_PARAM_construct_end();
    must(context != nullptr && EVP_PKEY_fromdata_init(context) == 1, "the start of an import");
    if (EVP_PKEY_fromdata(context, &key, selection, parameters) != 1) {
        key = nullptr;
        ERR_clear_error();
    }
    EVP_PKEY_CTX_free(context);
    return key;
}

static void openssl_export(uint8_t *out, size_t len, const EVP_PKEY *key, const char *parameter)
{
    size_t written = 0;

    must(EVP_PKEY_get_octet_string_param(key, parameter, out, len, &written) == 1 &&
             written == len,
         "the export of a key");
}

static void openssl_encaps(uint8_t ciphertext[static MLKEM_CIPHERTEXT_BYTES],
                           uint8_t secret[static MLKEM_SHARED_SECRET_BYTES], EVP_PKEY *key,
                           const uint8_t random[static MLKEM_RANDOM_BYTES])
{
    EVP_PKEY_CTX *context = EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr);
    uint8_t copy[MLKEM_RANDOM_BYTES];
    size_t ciphertext_len = MLKEM_CIPHERTEXT_BYTES;
    size_t secret_len = MLKEM_SHARED_SECRET_BYTES;
    OSSL_PARAM parameters[2];

    memcpy(copy, random, sizeof copy);
    parameters[0] = OSSL_PARAM_construct_octet_string(OSSL_KEM_PARAM_IKME, copy, sizeof copy);
    parameters[1] = OSSL_PARAM_construct_end();
    must(context != nullptr && EVP_PKEY_encapsulate_init(context, parameters) == 1 &&
             EVP_PKEY_encapsulate(context, ciphertext, &ciphertext_len, secret, &secret_len) ==
                 1 &&
             ciphertext_len == MLKEM_CIPHERTEXT_BYTES && secret_len == MLKEM_SHARED_SECRET_BYTES,
         "an encapsulation");
    EVP_PKEY_CTX_free(context);
}

static void openssl_decaps(uint8_t secret[static MLKEM_SHARED_SECRET_BYTES], EVP_PKEY *key,
                           const uint8_t ciphertext[static MLKEM_CIPHERTEXT_BYTES])
{
    EVP_PKEY_CTX *context = EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr);
    size_t secret_len = MLKEM_SHARED_SECRET_BYTES;

    must(context != nullptr && EVP_PKEY_decapsulate_init(context, nullptr) == 1 &&
             EVP_PKEY_decapsulate(context, secret, &secret_len, ciphertext,
                                  MLKEM_CIPHERTEXT_BYTES) == 1 &&
             secret_len == MLKEM_SHARED_SECRET_BYTES,
         "a decapsulation");
    EVP_PKEY_CTX_free(context);
}

enum : size_t {
    // The numbers of 12 bits at the start of an encapsulation key, and the
    // modulus that they have to be below.
    MLKEM_NUMBERS = 1024,
    MLKEM_Q = 3329,
    // How many damaged ciphertexts a case opens.
    MLKEM_DAMAGED = 12,
};

// Puts a number of 12 bits where the number with the given index lies in
// an encoding (FIPS 203, algorithm 5).
static void mlkem_set_number(uint8_t *bytes, size_t index, size_t value)
{
    uint8_t *pair = bytes + index / 2 * 3;

    if (index % 2 == 0) {
        pair[0] = (uint8_t)value;
        pair[1] = (uint8_t)((pair[1] & 0xf0) | value >> 8);
    } else {
        pair[1] = (uint8_t)((pair[1] & 0x0f) | value << 4);
        pair[2] = (uint8_t)(value >> 4);
    }
}

static void differ_mlkem(unsigned long cases)
{
    for (unsigned long number = 0; number < cases; number++) {
        uint8_t seed[MLKEM_SEED_BYTES], random[MLKEM_RANDOM_BYTES];
        uint8_t ek[MLKEM_ENCAPSULATION_KEY_BYTES], their_ek[MLKEM_ENCAPSULATION_KEY_BYTES];
        uint8_t dk[MLKEM_DECAPSULATION_KEY_BYTES], their_dk[MLKEM_DECAPSULATION_KEY_BYTES];
        uint8_t ciphertext[MLKEM_CIPHERTEXT_BYTES], their_ciphertext[MLKEM_CIPHERTEXT_BYTES];
        uint8_t secret[MLKEM_SHARED_SECRET_BYTES], their_secret[MLKEM_SHARED_SECRET_BYTES];
        uint8_t opened[MLKEM_SHARED_SECRET_BYTES], their_opened[MLKEM_SHARED_SECRET_BYTES];

        random_bytes(seed, sizeof seed);
        random_bytes(random, sizeof random);

        mlkem_keygen(ek, dk, seed);
        EVP_PKEY *pair = openssl_generate(MLKEM, OSSL_PKEY_PARAM_ML_KEM_SEED, seed, sizeof seed);
        openssl_export(their_ek, sizeof their_ek, pair, OSSL_PKEY_PARAM_PUB_KEY);
        openssl_export(their_dk, sizeof their_dk, pair, OSSL_PKEY_PARAM_PRIV_KEY);
        expect(memcmp(ek, their_ek, sizeof ek) == 0 && memcmp(dk, their_dk, sizeof dk) == 0, MLKEM,
               number, "the keys differ");
        EVP_PKEY_free(pair);

        // Each key from its bytes alone, as the two ends of a connection
        // have them.
        EVP_PKEY *public_key =
            openssl_import(MLKEM, OSSL_PKEY_PARAM_PUB_KEY, EVP_PKEY_PUBLIC_KEY, ek, sizeof ek);
        EVP_PKEY *private_key =
            openssl_import(MLKEM, OSSL_PKEY_PARAM_PRIV_KEY, EVP_PKEY_KEYPAIR, dk, sizeof dk);
        must(public_key != nullptr && private_key != nullptr, "the import of a key");

        const bool valid = mlkem_encaps(ciphertext, secret, ek, random);
        openssl_encaps(their_ciphertext, their_secret, public_key, random);
        expect(valid && memcmp(ciphertext, their_ciphertext, sizeof ciphertext) == 0 &&
                   memcmp(secret, their_secret, sizeof secret) == 0,
               MLKEM, number, "the ciphertexts or the secrets differ");

        mlkem_decaps(opened, dk, their_ciphertext);
        openssl_decaps(their_opened, private_key, ciphertext);
        expect(memcmp(opened, secret, sizeof secret) == 0 &&
                   memcmp(their_opened, secret, sizeof secret) == 0,
               MLKEM, number, "a ciphertext opens to another secret");

        // Ciphertexts that no encapsulation made: random bytes, and the
        // ciphertext above with one bit changed. Both sides open each to
        // the same secret, which is not the one above.
        for (size_t d = 0; d < MLKEM_DAMAGED; d++) {
            uint8_t damaged[MLKEM_CIPHERTEXT_BYTES];

            if (d == 0) {
                random_bytes(damaged, sizeof damaged);
            } else {
                memcpy(damaged, ciphertext, sizeof damaged);
                damaged[random_below(sizeof damaged)] ^= random_bit();
            }
            mlkem_decaps(opened, dk, damaged);
            openssl_decaps(their_opened, private_key, damaged);
            expect(memcmp(opened, their_opened, sizeof opened) == 0 &&
                       memcmp(opened, secret, sizeof secret) != 0,
                   MLKEM, number, "a damaged ciphertext is opened differently");
        }

        // An encapsulation key with a number that is not below q: both
        // sides refuse it.
        const size_t index = random_below(MLKEM_NUMBERS);

        mlkem_set_number(ek, index, MLKEM_Q + random_below(4096 - MLKEM_Q));
        EVP_PKEY *refused =
            openssl_import(MLKEM, OSSL_PKEY_PARAM_PUB_KEY, EVP_PKEY_PUBLIC_KEY, ek, sizeof ek);
        expect(!mlkem_encaps(ciphertext, secret, ek, random) && refused == nullptr, MLKEM, number,
               "a key with a number that is not below q is accepted");

        EVP_PKEY_free(refused);
        EVP_PKEY_free(public_key);
        EVP_PKEY_free(private_key);
    }
}

// The context of a signature is at most 255 bytes, which OpenSSL takes as
// a parameter.
static OSSL_PARAM slhdsa_context(uint8_t copy[static SLHDSA_CONTEXT_MAX], const uint8_t *ctx,
                                 size_t ctx_len)
{
    memcpy(copy, ctx, ctx_len);
    return OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, copy, ctx_len);
}

static void openssl_sign(uint8_t sig[static SLHDSA_SIGNATURE_BYTES], EVP_SIGNATURE *algorithm,
                         EVP_PKEY *key, const uint8_t *msg, size_t msg_len, const uint8_t *ctx,
                         size_t ctx_len, const uint8_t *addrnd)
{
    EVP_PKEY_CTX *context = EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr);
    uint8_t ctx_copy[SLHDSA_CONTEXT_MAX];
    uint8_t addrnd_copy[SLHDSA_ADDRND_BYTES];
    int deterministic = 1;
    size_t sig_len = SLHDSA_SIGNATURE_BYTES;
    OSSL_PARAM parameters[3];

    parameters[0] = slhdsa_context(ctx_copy, ctx, ctx_len);
    if (addrnd != nullptr) {
        memcpy(addrnd_copy, addrnd, sizeof addrnd_copy);
        parameters[1] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_TEST_ENTROPY,
                                                          addrnd_copy, sizeof addrnd_copy);
    } else {
        parameters[1] =
            OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &deterministic);
    }
    parameters[2] = OSSL_PARAM_construct_end();
    must(context != nullptr && EVP_PKEY_sign_message_init(context, algorithm, parameters) == 1 &&
             EVP_PKEY_sign(context, sig, &sig_len, msg, msg_len) == 1 &&
             sig_len == SLHDSA_SIGNATURE_BYTES,
         "a signature");
    EVP_PKEY_CTX_free(context);
}

static bool openssl_verify(EVP_SIGNATURE *algorithm, EVP_PKEY *key, const uint8_t *msg,
                           size_t msg_len, const uint8_t *ctx, size_t ctx_len, const uint8_t *sig,
                           size_t sig_len)
{
    EVP_PKEY_CTX *context = EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr);
    uint8_t ctx_copy[SLHDSA_CONTEXT_MAX];
    OSSL_PARAM parameters[2];

    parameters[0] = slhdsa_context(ctx_copy, ctx, ctx_len);
    parameters[1] = OSSL_PARAM_construct_end();
    must(context != nullptr && EVP_PKEY_verify_message_init(context, algorithm, parameters) == 1,
         "the start of a verification");
    const bool valid = EVP_PKEY_verify(context, sig, sig_len, msg, msg_len) == 1;

    ERR_clear_error();
    EVP_PKEY_CTX_free(context);
    return valid;
}

enum : size_t {
    SLHDSA_MESSAGE_MAX = 70000,
    // How many signatures with one bit changed a case verifies.
    SLHDSA_DAMAGED = 40,
};

// The message, the signature of each side, and what both sides are asked
// to verify.
struct slhdsa_case {
    EVP_SIGNATURE *algorithm;
    unsigned long number;
    uint8_t pk[SLHDSA_PUBLIC_KEY_BYTES];
    EVP_PKEY *public_key;
    uint8_t message[SLHDSA_MESSAGE_MAX];
    size_t message_len;
    uint8_t context[SLHDSA_CONTEXT_MAX];
    size_t context_len;
    // One byte more than a signature, for the signature that is too long.
    uint8_t signature[SLHDSA_SIGNATURE_BYTES + 1];
    uint8_t their_signature[SLHDSA_SIGNATURE_BYTES];
};

// Whether both sides judge a signature as `valid` says.
static void slhdsa_judged(const struct slhdsa_case *c, const uint8_t *signature,
                          size_t signature_len, size_t message_len, size_t context_len,
                          bool valid, const char *what)
{
    const bool ours = slhdsa_verify(c->pk, c->message, message_len, c->context, context_len,
                                    signature, signature_len);
    const bool theirs = openssl_verify(c->algorithm, c->public_key, c->message, message_len,
                                       c->context, context_len, signature, signature_len);

    expect(ours == valid && theirs == valid, SLHDSA, c->number, what);
}

static void differ_slhdsa(unsigned long cases)
{
    static struct slhdsa_case c;

    c.algorithm = EVP_SIGNATURE_fetch(nullptr, SLHDSA, nullptr);
    must(c.algorithm != nullptr, "the choice of the signature");
    for (c.number = 0; c.number < cases; c.number++) {
        uint8_t seed[SLHDSA_SEED_BYTES], addrnd[SLHDSA_ADDRND_BYTES];
        uint8_t sk[SLHDSA_SECRET_KEY_BYTES];
        uint8_t their_pk[SLHDSA_PUBLIC_KEY_BYTES], their_sk[SLHDSA_SECRET_KEY_BYTES];
        // Messages are often short, sometimes longer than a block of the
        // hash, now and then long. Contexts have every length, the
        // shortest and the longest more often.
        const size_t message_kind = random_below(10);
        const size_t context_kind = random_below(4);
        const bool hedged = random_below(2) == 1;

        c.message_len = random_below(message_kind < 5 ? 140 : 1200);
        if (message_kind == 9) {
            c.message_len = random_below(SLHDSA_MESSAGE_MAX);
        }
        c.context_len = random_below(SLHDSA_CONTEXT_MAX + 1);
        if (context_kind < 2) {
            c.context_len = context_kind == 0 ? 0 : SLHDSA_CONTEXT_MAX;
        }
        random_bytes(seed, sizeof seed);
        random_bytes(addrnd, sizeof addrnd);
        random_bytes(c.message, c.message_len);
        random_bytes(c.context, sizeof c.context);

        slhdsa_keygen(c.pk, sk, seed);
        EVP_PKEY *pair = openssl_generate(SLHDSA, OSSL_PKEY_PARAM_SLH_DSA_SEED, seed, sizeof seed);
        openssl_export(their_pk, sizeof their_pk, pair, OSSL_PKEY_PARAM_PUB_KEY);
        openssl_export(their_sk, sizeof their_sk, pair, OSSL_PKEY_PARAM_PRIV_KEY);
        expect(memcmp(c.pk, their_pk, sizeof their_pk) == 0 &&
                   memcmp(sk, their_sk, sizeof sk) == 0,
               SLHDSA, c.number, "the keys differ");
        EVP_PKEY_free(pair);

        EVP_PKEY *private_key =
            openssl_import(SLHDSA, OSSL_PKEY_PARAM_PRIV_KEY, EVP_PKEY_KEYPAIR, sk, sizeof sk);
        c.public_key = openssl_import(SLHDSA, OSSL_PKEY_PARAM_PUB_KEY, EVP_PKEY_PUBLIC_KEY, c.pk,
                                      sizeof c.pk);
        must(private_key != nullptr && c.public_key != nullptr, "the import of a key");

        slhdsa_sign(c.signature, sk, c.message, c.message_len, c.context, c.context_len,
                    hedged ? addrnd : nullptr);
        openssl_sign(c.their_signature, c.algorithm, private_key, c.message, c.message_len,
                     c.context, c.context_len, hedged ? addrnd : nullptr);
        expect(memcmp(c.signature, c.their_signature, SLHDSA_SIGNATURE_BYTES) == 0, SLHDSA,
               c.number, "the signatures differ");
        slhdsa_judged(&c, c.their_signature, SLHDSA_SIGNATURE_BYTES, c.message_len, c.context_len,
                      true, "a signature is not accepted");

        // What no longer fits: a bit of the signature changed, a signature
        // that is a byte short or a byte long or empty, a bit of the message
        // changed, a context that is a byte short, and another key.
        for (size_t d = 0; d < SLHDSA_DAMAGED; d++) {
            const size_t at = random_below(SLHDSA_SIGNATURE_BYTES);
            const uint8_t bit = random_bit();

            c.signature[at] ^= bit;
            slhdsa_judged(&c, c.signature, SLHDSA_SIGNATURE_BYTES, c.message_len, c.context_len,
                          false, "a damaged signature is accepted");
            c.signature[at] ^= bit;
        }
        c.signature[SLHDSA_SIGNATURE_BYTES] = 0;
        slhdsa_judged(&c, c.signature, SLHDSA_SIGNATURE_BYTES - 1, c.message_len, c.context_len,
                      false, "a short signature is accepted");
        slhdsa_judged(&c, c.signature, SLHDSA_SIGNATURE_BYTES + 1, c.message_len, c.context_len,
                      false, "a long signature is accepted");
        slhdsa_judged(&c, c.signature, 0, c.message_len, c.context_len, false,
                      "an empty signature is accepted");
        if (c.message_len != 0) {
            const size_t at = random_below(c.message_len);
            const uint8_t bit = random_bit();

            c.message[at] ^= bit;
            slhdsa_judged(&c, c.signature, SLHDSA_SIGNATURE_BYTES, c.message_len, c.context_len,
                          false, "a changed message is accepted");
            c.message[at] ^= bit;
            slhdsa_judged(&c, c.signature, SLHDSA_SIGNATURE_BYTES, c.message_len - 1,
                          c.context_len, false, "a shorter message is accepted");
        }
        if (c.context_len != 0) {
            slhdsa_judged(&c, c.signature, SLHDSA_SIGNATURE_BYTES, c.message_len,
                          c.context_len - 1, false, "a shorter context is accepted");
        }
        EVP_PKEY_free(c.public_key);
        c.pk[random_below(sizeof c.pk)] ^= random_bit();
        c.public_key = openssl_import(SLHDSA, OSSL_PKEY_PARAM_PUB_KEY, EVP_PKEY_PUBLIC_KEY, c.pk,
                                      sizeof c.pk);
        must(c.public_key != nullptr, "the import of a key");
        slhdsa_judged(&c, c.signature, SLHDSA_SIGNATURE_BYTES, c.message_len, c.context_len,
                      false, "another key accepts the signature");

        EVP_PKEY_free(c.public_key);
        EVP_PKEY_free(private_key);
    }
    EVP_SIGNATURE_free(c.algorithm);
}

int main(int argc, char **argv)
{
    const char *seed = argc > 1 ? argv[1] : "differ";
    const unsigned long mlkem_cases = argc > 2 ? strtoul(argv[2], nullptr, 10) : 2000;
    const unsigned long slhdsa_cases = argc > 3 ? strtoul(argv[3], nullptr, 10) : 4;

    shake256_init(&stream);
    keccak_absorb(&stream, (const uint8_t *)seed, strlen(seed));
    differ_mlkem(mlkem_cases);
    differ_slhdsa(slhdsa_cases);
    printf("%lu cases of ML-KEM and %lu of SLH-DSA against %s: %lu failed\n", mlkem_cases,
           slhdsa_cases, OpenSSL_version(OPENSSL_VERSION), failed_cases);
    return failed_cases == 0 ? 0 : 1;
}
