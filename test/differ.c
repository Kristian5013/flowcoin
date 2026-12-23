// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

// A second opinion from OpenSSL. Random inputs go to the code here and to
// OpenSSL's ML-KEM-1024, SLH-DSA-SHAKE-256s, ChaCha20-Poly1305 and KMAC256,
// and what the two return has to be the same bytes. Each also has to judge
// what the other made, and what was damaged, as the other does.
//
// OpenSSL has no transport like the one here. One is put together from its
// primitives, as transport.h and transport.c describe the protocol, and it
// has to send what the transport sends, byte for byte.
//
// The known answers of the tests are from NIST and from transcriptions of
// the standards, for inputs that were chosen. These inputs nobody chose:
// they are a stream of SHAKE256 from a seed, so a run can be had again.
//
// Usage: differ [SEED [ML-KEM-CASES [SLH-DSA-CASES [SYMMETRIC-CASES
//               [TRANSPORT-CASES]]]]]

#include "base/bytes.h"
#include "crypto/chachapoly.h"
#include "crypto/keccak.h"
#include "crypto/mlkem.h"
#include "crypto/slhdsa.h"
#include "net/transport.h"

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
static const char CHACHAPOLY[] = "ChaCha20-Poly1305";
static const char KMAC[] = "KMAC256";
static const char TRANSPORT[] = "the transport";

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

// ChaCha20 of OpenSSL: its initialization vector is the number of the
// first block, the lowest byte first, and then the nonce.
static void openssl_stream(uint8_t *out, const uint8_t *in, size_t len,
                           const uint8_t key[static CHACHAPOLY_KEY_BYTES],
                           const uint8_t nonce[static CHACHAPOLY_NONCE_BYTES], uint32_t counter)
{
    EVP_CIPHER_CTX *context = EVP_CIPHER_CTX_new();
    uint8_t iv[4 + CHACHAPOLY_NONCE_BYTES];
    int written = 0;
    int last = 0;

    store32_le(iv, counter);
    memcpy(iv + 4, nonce, CHACHAPOLY_NONCE_BYTES);
    must(context != nullptr &&
             EVP_EncryptInit_ex2(context, EVP_chacha20(), key, iv, nullptr) == 1 &&
             EVP_EncryptUpdate(context, out, &written, in, (int)len) == 1 &&
             EVP_EncryptFinal_ex(context, out + written, &last) == 1 &&
             (size_t)written + (size_t)last == len,
         "the cipher");
    EVP_CIPHER_CTX_free(context);
}

static void openssl_seal(uint8_t *ciphertext, uint8_t tag[static CHACHAPOLY_TAG_BYTES],
                         const uint8_t *plaintext, size_t len, const uint8_t *aad, size_t aad_len,
                         const uint8_t nonce[static CHACHAPOLY_NONCE_BYTES],
                         const uint8_t key[static CHACHAPOLY_KEY_BYTES])
{
    EVP_CIPHER_CTX *context = EVP_CIPHER_CTX_new();
    int written = 0;
    int last = 0;

    must(context != nullptr &&
             EVP_EncryptInit_ex2(context, EVP_chacha20_poly1305(), key, nonce, nullptr) == 1 &&
             (aad_len == 0 ||
              EVP_EncryptUpdate(context, nullptr, &written, aad, (int)aad_len) == 1) &&
             EVP_EncryptUpdate(context, ciphertext, &written, plaintext, (int)len) == 1 &&
             EVP_EncryptFinal_ex(context, ciphertext + written, &last) == 1 &&
             (size_t)written + (size_t)last == len &&
             EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_AEAD_GET_TAG, CHACHAPOLY_TAG_BYTES, tag) == 1,
         "the sealing of a text");
    EVP_CIPHER_CTX_free(context);
}

static bool openssl_open(uint8_t *plaintext, const uint8_t *ciphertext, size_t len,
                         const uint8_t tag[static CHACHAPOLY_TAG_BYTES], const uint8_t *aad,
                         size_t aad_len, const uint8_t nonce[static CHACHAPOLY_NONCE_BYTES],
                         const uint8_t key[static CHACHAPOLY_KEY_BYTES])
{
    EVP_CIPHER_CTX *context = EVP_CIPHER_CTX_new();
    uint8_t tag_copy[CHACHAPOLY_TAG_BYTES];
    int written = 0;
    int last = 0;

    memcpy(tag_copy, tag, sizeof tag_copy);
    must(context != nullptr &&
             EVP_DecryptInit_ex2(context, EVP_chacha20_poly1305(), key, nonce, nullptr) == 1 &&
             EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_AEAD_SET_TAG, CHACHAPOLY_TAG_BYTES,
                                 tag_copy) == 1 &&
             (aad_len == 0 ||
              EVP_DecryptUpdate(context, nullptr, &written, aad, (int)aad_len) == 1) &&
             EVP_DecryptUpdate(context, plaintext, &written, ciphertext, (int)len) == 1,
         "the opening of a text");
    const bool valid = EVP_DecryptFinal_ex(context, plaintext + written, &last) == 1;

    ERR_clear_error();
    EVP_CIPHER_CTX_free(context);
    return valid;
}

enum : size_t {
    TEXT_MAX = 70000,
    AAD_MAX = 300,
    // How many damaged texts a case opens.
    CHACHAPOLY_DAMAGED = 6,
};

// A length for a text: often that of a few blocks, sometimes of several
// batches of the code for AVX2, now and then long.
static size_t random_text_len(void)
{
    const size_t kind = random_below(10);

    return random_below(kind < 5 ? 200 : kind < 9 ? 2100 : TEXT_MAX + 1);
}

// What both sides are asked to open.
struct sealed {
    unsigned long number;
    uint8_t key[CHACHAPOLY_KEY_BYTES];
    uint8_t nonce[CHACHAPOLY_NONCE_BYTES];
    uint8_t aad[AAD_MAX];
    size_t aad_len;
    uint8_t text[TEXT_MAX];
    uint8_t ciphertext[TEXT_MAX + 1];
    size_t len;
    uint8_t tag[CHACHAPOLY_TAG_BYTES];
};

// Whether both sides judge a sealed text as `valid` says. One that is
// refused leaves zeros here.
static void chachapoly_judged(const struct sealed *c, size_t len, size_t aad_len, bool valid,
                              const char *what)
{
    static uint8_t opened[TEXT_MAX + 1], their_opened[TEXT_MAX + 1];
    bool zeros = true;

    memset(opened, 0xff, len);
    const bool ours =
        chachapoly_open(opened, c->ciphertext, len, c->tag, c->aad, aad_len, c->nonce, c->key);
    const bool theirs = openssl_open(their_opened, c->ciphertext, len, c->tag, c->aad, aad_len,
                                     c->nonce, c->key);

    expect(ours == valid && theirs == valid, CHACHAPOLY, c->number, what);
    if (valid) {
        expect(memcmp(opened, c->text, len) == 0 && memcmp(their_opened, c->text, len) == 0,
               CHACHAPOLY, c->number, "a text opens to another text");
    } else {
        for (size_t i = 0; i < len; i++) {
            zeros &= opened[i] == 0;
        }
        expect(zeros, CHACHAPOLY, c->number, "a text that was refused is left behind");
    }
}

static void differ_chachapoly(unsigned long cases)
{
    static struct sealed c;
    static uint8_t output[TEXT_MAX], their_output[TEXT_MAX];

    for (c.number = 0; c.number < cases; c.number++) {
        uint8_t counter_bytes[4];
        uint8_t their_tag[CHACHAPOLY_TAG_BYTES];
        const size_t aad_kind = random_below(4);

        c.len = random_text_len();
        c.aad_len = aad_kind == 0 ? 0 : random_below(aad_kind < 3 ? 40 : AAD_MAX + 1);
        random_bytes(c.key, sizeof c.key);
        random_bytes(c.nonce, sizeof c.nonce);
        random_bytes(c.aad, sizeof c.aad);
        random_bytes(c.text, c.len);
        random_bytes(counter_bytes, sizeof counter_bytes);

        // The cipher, from any block on that leaves the stream long enough,
        // and now and then from the block with which it ends exactly.
        const uint32_t blocks = (uint32_t)((c.len + 63) / 64);
        uint32_t counter = load32_le(counter_bytes);

        if (counter > UINT32_MAX - blocks || random_below(8) == 0) {
            counter = UINT32_MAX - blocks + 1;
        }
        chacha20(output, c.text, c.len, c.key, c.nonce, counter);
        openssl_stream(their_output, c.text, c.len, c.key, c.nonce, counter);
        expect(memcmp(output, their_output, c.len) == 0, CHACHAPOLY, c.number,
               "the streams differ");

        chachapoly_seal(c.ciphertext, c.tag, c.text, c.len, c.aad, c.aad_len, c.nonce, c.key);
        openssl_seal(their_output, their_tag, c.text, c.len, c.aad, c.aad_len, c.nonce, c.key);
        expect(memcmp(c.ciphertext, their_output, c.len) == 0 &&
                   memcmp(c.tag, their_tag, sizeof their_tag) == 0,
               CHACHAPOLY, c.number, "the ciphertexts or the tags differ");
        chachapoly_judged(&c, c.len, c.aad_len, true, "a sealed text is not accepted");

        // What no longer fits: a bit changed in the tag, in the ciphertext,
        // in the additional data, in the nonce or in the key, and a text or
        // additional data that is a byte short or a byte long.
        for (size_t d = 0; d < CHACHAPOLY_DAMAGED; d++) {
            uint8_t *const places[] = {c.tag, c.ciphertext, c.aad, c.nonce, c.key};
            const size_t lengths[] = {sizeof c.tag, c.len, c.aad_len, sizeof c.nonce,
                                      sizeof c.key};
            const size_t which = d < 2 ? d : random_below(5);

            if (lengths[which] != 0) {
                const size_t at = random_below(lengths[which]);
                const uint8_t bit = random_bit();

                places[which][at] ^= bit;
                chachapoly_judged(&c, c.len, c.aad_len, false, "a damaged text is accepted");
                places[which][at] ^= bit;
            }
        }
        if (c.len != 0) {
            chachapoly_judged(&c, c.len - 1, c.aad_len, false, "a shorter text is accepted");
        }
        c.ciphertext[c.len] = 0;
        chachapoly_judged(&c, c.len + 1, c.aad_len, false, "a longer text is accepted");
        if (c.aad_len != 0) {
            chachapoly_judged(&c, c.len, c.aad_len - 1, false,
                              "shorter additional data is accepted");
        }
    }
}

enum : size_t {
    // OpenSSL takes keys of 4 to 512 bytes and customization strings of up
    // to 512.
    KMAC_KEY_MIN = 4,
    KMAC_KEY_MAX = 512,
    KMAC_CUSTOM_MAX = 512,
    KMAC_OUTPUT_MAX = 400,
};

static void openssl_kmac(uint8_t *out, size_t out_len, const uint8_t *key, size_t key_len,
                         const uint8_t *custom, size_t custom_len, const uint8_t *message,
                         size_t message_len)
{
    EVP_MAC *algorithm = EVP_MAC_fetch(nullptr, "KMAC-256", nullptr);
    EVP_MAC_CTX *context = EVP_MAC_CTX_new(algorithm);
    uint8_t key_copy[KMAC_KEY_MAX];
    uint8_t custom_copy[KMAC_CUSTOM_MAX];
    size_t written = 0;
    size_t count = 0;
    OSSL_PARAM parameters[4];

    assert(key_len <= sizeof key_copy && custom_len <= sizeof custom_copy);
    memcpy(key_copy, key, key_len);
    memcpy(custom_copy, custom, custom_len);
    parameters[count++] = OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_KEY, key_copy, key_len);
    if (custom_len != 0) {
        parameters[count++] =
            OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_CUSTOM, custom_copy, custom_len);
    }
    parameters[count++] = OSSL_PARAM_construct_size_t(OSSL_MAC_PARAM_SIZE, &out_len);
    parameters[count] = OSSL_PARAM_construct_end();
    must(context != nullptr && EVP_MAC_init(context, nullptr, 0, parameters) == 1 &&
             EVP_MAC_update(context, message, message_len) == 1 &&
             EVP_MAC_final(context, out, &written, out_len) == 1 && written == out_len,
         "KMAC");
    EVP_MAC_CTX_free(context);
    EVP_MAC_free(algorithm);
}

static void differ_kmac(unsigned long cases)
{
    static uint8_t message[TEXT_MAX];

    for (unsigned long number = 0; number < cases; number++) {
        uint8_t key[KMAC_KEY_MAX], custom[KMAC_CUSTOM_MAX];
        uint8_t output[KMAC_OUTPUT_MAX], their_output[KMAC_OUTPUT_MAX];
        // Keys of the length that the transport has, and of any other;
        // customization strings of none, of a few bytes and of many.
        const size_t custom_kind = random_below(3);
        const size_t key_len = random_below(3) == 0
                                   ? 32
                                   : KMAC_KEY_MIN + random_below(KMAC_KEY_MAX - KMAC_KEY_MIN + 1);
        const size_t custom_len =
            custom_kind == 0 ? 0 : random_below(custom_kind == 1 ? 40 : KMAC_CUSTOM_MAX + 1);
        const size_t message_len = random_text_len();
        const size_t output_len = 1 + random_below(KMAC_OUTPUT_MAX);
        // The message goes in as one piece or as three.
        const size_t first = random_below(message_len + 1);
        const size_t second = random_below(message_len - first + 1);
        struct keccak sponge;

        random_bytes(key, key_len);
        random_bytes(custom, custom_len);
        random_bytes(message, message_len);

        kmac256_init(&sponge, key, key_len, custom, custom_len);
        keccak_absorb(&sponge, message, first);
        keccak_absorb(&sponge, message + first, second);
        keccak_absorb(&sponge, message + first + second, message_len - first - second);
        kmac256_finish(&sponge, output, output_len);
        openssl_kmac(their_output, output_len, key, key_len, custom, custom_len, message,
                     message_len);
        expect(memcmp(output, their_output, output_len) == 0, KMAC, number, "the outputs differ");
    }
}

// The transport as transport.c describes it, from the primitives of
// OpenSSL: the keys of one direction.
struct model_direction {
    uint8_t key[CHACHAPOLY_KEY_BYTES];
    uint8_t mask[TRANSPORT_LENGTH_BYTES];
    uint64_t number;
};

static void model_nonce(uint8_t nonce[static CHACHAPOLY_NONCE_BYTES], uint64_t number,
                        uint32_t purpose)
{
    store64_le(nonce, number);
    store32_le(nonce + 8, purpose);
}

// The key of the packet that the direction numbers, from the key before
// it: the start of a block of the cipher under that key, and after it the
// mask of the length.
static void model_succeed(struct model_direction *direction)
{
    uint8_t nonce[CHACHAPOLY_NONCE_BYTES];
    uint8_t block[64] = {0};

    model_nonce(nonce, direction->number, 1);
    openssl_stream(block, block, sizeof block, direction->key, nonce, 0);
    memcpy(direction->key, block, sizeof direction->key);
    memcpy(direction->mask, block + sizeof direction->key, sizeof direction->mask);
}

static void model_start(struct model_direction *direction,
                        const uint8_t first_key[static CHACHAPOLY_KEY_BYTES])
{
    memcpy(direction->key, first_key, sizeof direction->key);
    direction->number = 0;
    model_succeed(direction);
}

static void model_seal(struct model_direction *direction, uint8_t *packet,
                       const uint8_t *contents, size_t len)
{
    uint8_t nonce[CHACHAPOLY_NONCE_BYTES];
    uint8_t *const sealed = packet + TRANSPORT_LENGTH_BYTES;

    for (size_t i = 0; i < TRANSPORT_LENGTH_BYTES; i++) {
        packet[i] = (uint8_t)(len >> 8 * i) ^ direction->mask[i];
    }
    model_nonce(nonce, direction->number, 0);
    openssl_seal(sealed, sealed + len, contents, len, packet, TRANSPORT_LENGTH_BYTES, nonce,
                 direction->key);
    direction->number++;
    model_succeed(direction);
}

enum : size_t {
    NETWORK_MAX = 300,
    // How many packets the two ends of a case send each other.
    TRANSPORT_PACKETS = 12,
};

static void differ_transport(unsigned long cases)
{
    static const uint8_t label[] = "FlowCoin transport v1";
    static uint8_t contents[TEXT_MAX], opened[TEXT_MAX];
    static uint8_t packet[TEXT_MAX + TRANSPORT_OVERHEAD];
    static uint8_t their_packet[TEXT_MAX + TRANSPORT_OVERHEAD];

    for (unsigned long number = 0; number < cases; number++) {
        uint8_t seed[TRANSPORT_SEED_BYTES], random[TRANSPORT_RANDOM_BYTES];
        uint8_t initiation[TRANSPORT_INITIATION_BYTES], response[TRANSPORT_RESPONSE_BYTES];
        uint8_t their_initiation[TRANSPORT_INITIATION_BYTES];
        uint8_t their_response[TRANSPORT_RESPONSE_BYTES];
        uint8_t secret[MLKEM_SHARED_SECRET_BYTES], their_secret[MLKEM_SHARED_SECRET_BYTES];
        // The context of the key derivation: the name of the network and
        // the two messages.
        uint8_t context[NETWORK_MAX + TRANSPORT_INITIATION_BYTES + TRANSPORT_RESPONSE_BYTES];
        uint8_t derived[2 * CHACHAPOLY_KEY_BYTES + TRANSPORT_SESSION_BYTES];
        const uint8_t *their_session = derived + 2 * CHACHAPOLY_KEY_BYTES;
        const size_t network_kind = random_below(3);
        const size_t network_len =
            network_kind == 0 ? 0 : random_below(network_kind == 1 ? 40 : NETWORK_MAX + 1);
        uint8_t *const network = context;
        struct transport ends[2];
        struct model_direction directions[2];

        random_bytes(seed, sizeof seed);
        random_bytes(random, sizeof random);
        random_bytes(network, network_len);

        transport_initiate(&ends[0], initiation, seed);
        const bool valid =
            transport_respond(&ends[1], response, initiation, random, network, network_len);
        transport_complete(&ends[0], response, network, network_len);

        // The exchange as OpenSSL makes it.
        EVP_PKEY *pair = openssl_generate(MLKEM, OSSL_PKEY_PARAM_ML_KEM_SEED, seed, sizeof seed);
        openssl_export(their_initiation, sizeof their_initiation, pair, OSSL_PKEY_PARAM_PUB_KEY);
        EVP_PKEY *public_key = openssl_import(MLKEM, OSSL_PKEY_PARAM_PUB_KEY, EVP_PKEY_PUBLIC_KEY,
                                              their_initiation, sizeof their_initiation);
        must(public_key != nullptr, "the import of a key");
        openssl_encaps(their_response, their_secret, public_key, random);
        openssl_decaps(secret, pair, their_response);
        expect(valid && memcmp(initiation, their_initiation, sizeof initiation) == 0 &&
                   memcmp(response, their_response, sizeof response) == 0 &&
                   memcmp(secret, their_secret, sizeof secret) == 0,
               TRANSPORT, number, "the messages of the exchange differ");
        EVP_PKEY_free(public_key);
        EVP_PKEY_free(pair);

        memcpy(context + network_len, their_initiation, sizeof their_initiation);
        memcpy(context + network_len + sizeof their_initiation, their_response,
               sizeof their_response);
        openssl_kmac(derived, sizeof derived, their_secret, sizeof their_secret, label,
                     sizeof label - 1, context,
                     network_len + sizeof their_initiation + sizeof their_response);
        expect(ends[0].state == TRANSPORT_OPEN && ends[1].state == TRANSPORT_OPEN &&
                   memcmp(ends[0].session, their_session, TRANSPORT_SESSION_BYTES) == 0 &&
                   memcmp(ends[1].session, their_session, TRANSPORT_SESSION_BYTES) == 0,
               TRANSPORT, number, "the session identifiers differ");
        model_start(&directions[0], derived);
        model_start(&directions[1], derived + CHACHAPOLY_KEY_BYTES);

        // Packets from either end, as chance has it.
        for (size_t p = 0; p < TRANSPORT_PACKETS; p++) {
            const size_t from = random_below(2);
            const size_t len = random_text_len();
            const size_t packet_len = len + TRANSPORT_OVERHEAD;

            random_bytes(contents, len);
            transport_seal(&ends[from], packet, contents, len);
            model_seal(&directions[from], their_packet, contents, len);
            expect(memcmp(packet, their_packet, packet_len) == 0, TRANSPORT, number,
                   "the packets differ");
            expect(transport_packet_len(&ends[1 - from], their_packet) == packet_len &&
                       transport_open(&ends[1 - from], opened, their_packet, packet_len) &&
                       memcmp(opened, contents, len) == 0,
                   TRANSPORT, number, "a packet does not open to what was sealed");
            if (ends[1 - from].state != TRANSPORT_OPEN) {
                break;
            }
        }

        // And one that the model damaged, which ends the connection.
        if (ends[0].state == TRANSPORT_OPEN && ends[1].state == TRANSPORT_OPEN) {
            const size_t len = random_below(200);
            const size_t packet_len = len + TRANSPORT_OVERHEAD;

            random_bytes(contents, len);
            model_seal(&directions[0], their_packet, contents, len);
            their_packet[random_below(packet_len)] ^= random_bit();
            expect(!transport_open(&ends[1], opened, their_packet, packet_len) &&
                       ends[1].state == TRANSPORT_CLOSED,
                   TRANSPORT, number, "a damaged packet is accepted");
        }
        transport_wipe(&ends[0]);
        transport_wipe(&ends[1]);
    }
}

int main(int argc, char **argv)
{
    const char *seed = argc > 1 ? argv[1] : "differ";
    const unsigned long mlkem_cases = argc > 2 ? strtoul(argv[2], nullptr, 10) : 2000;
    const unsigned long slhdsa_cases = argc > 3 ? strtoul(argv[3], nullptr, 10) : 4;
    const unsigned long symmetric_cases = argc > 4 ? strtoul(argv[4], nullptr, 10) : 4000;
    const unsigned long transport_cases = argc > 5 ? strtoul(argv[5], nullptr, 10) : 400;

    shake256_init(&stream);
    keccak_absorb(&stream, (const uint8_t *)seed, strlen(seed));
    differ_mlkem(mlkem_cases);
    differ_slhdsa(slhdsa_cases);
    differ_chachapoly(symmetric_cases);
    differ_kmac(symmetric_cases);
    differ_transport(transport_cases);
    printf("%lu cases of ML-KEM, %lu of SLH-DSA, %lu each of ChaCha20-Poly1305 and KMAC256 and "
           "%lu of the transport\nagainst %s: %lu failed\n",
           mlkem_cases, slhdsa_cases, symmetric_cases, transport_cases,
           OpenSSL_version(OPENSSL_VERSION), failed_cases);
    return failed_cases == 0 ? 0 : 1;
}
