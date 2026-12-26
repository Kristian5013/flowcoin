// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

// Tests of the parts of fndsa.c. Nothing outside that file can call them,
// yet they have to be tested directly. The arithmetic must be right for
// every number that can reach it, and keys and signatures bring it the few
// that chance has in them; a signature that is refused shows nothing of
// what was computed on the way.
//
// So this file is fndsa.c with tests after it. The function that fndsa.c
// offers is renamed here, to leave the name to the core that the other
// tests call.
//
// A part is tested against what the specification says it computes,
// written here with divisions and remainders in the plainest order, and
// against answers of the transcription in vectors.py. The back end in use
// is also compared with the portable one, number for number.
#define fndsa_verify fndsa_parts_verify

#include "crypto/fndsa.c"

#include "test/check.h"
#include "test/fndsa/vectors.h"
#include "test/suites.h"

#include <string.h>

enum {
    HASH_LEN = 64,
    // The root of x^1024 + 1 that the transforms work with.
    ROOT = 7,
    // 2^16 modulo q.
    R = 4091,
    // The sizes that fndsa.c says its numbers have at most: what a
    // reduction leaves, what the transform takes and leaves, and what its
    // inverse leaves.
    REDUCED = 6145,
    // Below this size a reduction leaves the number of a residue that is
    // nearest to zero.
    NEAREST_BELOW = 30722,
    TRANSFORMED = 12864,
    RESTORED = 8444,
};

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

// The residue of any integer.
static int32_t residue(int64_t a)
{
    const int64_t r = a % FNDSA_Q;

    return (int32_t)(r < 0 ? r + FNDSA_Q : r);
}

static int32_t power(int32_t base, unsigned exponent)
{
    int32_t result = 1;

    for (unsigned i = 0; i < exponent; i++) {
        result = residue((int64_t)result * base);
    }
    return result;
}

// The ten bits of a number in the other order.
static unsigned reversed(unsigned value)
{
    unsigned result = 0;

    for (unsigned bit = 0; bit < 10; bit++) {
        result |= (value >> bit & 1) << (9 - bit);
    }
    return result;
}

static bool within(const struct fndsa_poly *f, int32_t size)
{
    for (size_t j = 0; j < FNDSA_N; j++) {
        if (f->c[j] > size || f->c[j] < -size) {
            return false;
        }
    }
    return true;
}

static bool same(const struct fndsa_poly *a, const struct fndsa_poly *b)
{
    return memcmp(a->c, b->c, sizeof a->c) == 0;
}

// Whether a polynomial is the one that vectors.h gives by its digest: the
// SHAKE256 of its coefficients, two bytes each, the low one first.
static bool is(const struct fndsa_poly *f, const char *hex)
{
    uint8_t bytes[2 * FNDSA_N];
    uint8_t expected[HASH_LEN];
    uint8_t actual[HASH_LEN];

    for (size_t j = 0; j < FNDSA_N; j++) {
        bytes[2 * j] = (uint8_t)f->c[j];
        bytes[2 * j + 1] = (uint8_t)((uint16_t)f->c[j] >> 8);
    }
    shake256(actual, sizeof actual, bytes, sizeof bytes);
    return unhex(expected, sizeof expected, hex) == sizeof expected &&
           memcmp(actual, expected, sizeof expected) == 0;
}

// Polynomial `number` of vectors.h.
static void polynomial(struct fndsa_poly *f, unsigned number)
{
    for (size_t i = 0; i < FNDSA_N; i++) {
        int32_t value;

        if (number == 0) {
            value = REDUCED;
        } else if (number == 1) {
            value = -REDUCED;
        } else if (number == 2) {
            value = i % 2 == 0 ? REDUCED : -REDUCED;
        } else if (number == 3) {
            value = i < FNDSA_N / 2 ? REDUCED : -REDUCED;
        } else {
            value = residue((int64_t)(i * i * (number + 3) + 131 * i + 7 * number + 1));
            value = value > FNDSA_Q / 2 ? value - FNDSA_Q : value;
        }
        f->c[i] = (int16_t)value;
    }
}

static void canonical(struct fndsa_poly *f)
{
    for (size_t j = 0; j < FNDSA_N; j++) {
        f->c[j] = fndsa_canonical(f->c[j]);
    }
}

// The constants are what their comments say.
static void test_constants(void)
{
    bool right = true;

    CHECK(R == 65536 % FNDSA_Q && power(ROOT, FNDSA_N) == FNDSA_Q - 1);
    CHECK((uint16_t)(FNDSA_QINV * FNDSA_Q) == 1 && FNDSA_QINV == (int16_t)FNDSA_QINV);
    CHECK(FNDSA_BARRETT == ((1 << 26) + FNDSA_Q / 2) / FNDSA_Q);
    for (unsigned i = 0; i < FNDSA_N; i++) {
        right &= residue(fndsa_zetas[i]) == residue((int64_t)power(ROOT, reversed(i)) * R);
        right &= fndsa_zetas[i] <= FNDSA_Q / 2 && fndsa_zetas[i] >= -(FNDSA_Q / 2);
    }
    CHECK(right);
    CHECK(residue((int64_t)FNDSA_UNSCALE * FNDSA_N) == residue((int64_t)R * R));
    CHECK(residue((int64_t)FNDSA_UNSCALE_ZETA * FNDSA_N) ==
          residue((int64_t)residue((int64_t)R * R) * power(ROOT, FNDSA_N / 2)));
    CHECK(FNDSA_HASHED_BELOW == 61445 && FNDSA_HASHED_BELOW + FNDSA_Q > 65535);
    CHECK(FNDSA_S2_BYTES == 1239 && FNDSA_S2_BITS == 9912);
    CHECK(FNDSA_KEY_HEADER == 10 && FNDSA_SIGNATURE_HEADER == 0x30 + 10);
    CHECK(FNDSA_LARGEST == 2047 && FNDSA_BOUND == 70265242);
    // What the comments of fndsa.c claim of the products.
    CHECK(TRANSFORMED * TRANSFORMED < FNDSA_Q << 15);
}

// The reductions, for every number that 16 bits hold, and the product, for
// every such number with every constant of the transforms.
static void test_reductions(void)
{
    bool right = true;

    for (int32_t a = INT16_MIN; a <= INT16_MAX; a++) {
        const int16_t near = fndsa_barrett((int16_t)a);

        right &= residue(near) == residue(a) && near <= REDUCED && near >= -REDUCED;
        right &= a >= NEAREST_BELOW || a <= -NEAREST_BELOW ||
                 (near <= FNDSA_Q / 2 && near >= -(FNDSA_Q / 2));
        right &= fndsa_canonical((int16_t)a) == residue(a);
    }
    CHECK(right);

    right = true;
    for (size_t i = 0; i < FNDSA_N + 2; i++) {
        const int16_t constant = i < FNDSA_N    ? fndsa_zetas[i]
                                 : i == FNDSA_N ? (int16_t)FNDSA_UNSCALE
                                                : (int16_t)FNDSA_UNSCALE_ZETA;

        for (int32_t a = INT16_MIN; a <= INT16_MAX; a += 3) {
            const int16_t product = fndsa_multiply((int16_t)a, constant);

            right &= residue((int64_t)product * 65536) == residue((int64_t)a * constant);
            right &= product < FNDSA_Q && product > -FNDSA_Q;
        }
    }
    CHECK(right);

    // The largest products that fndsa_montgomery takes.
    static const int32_t wide[] = {(FNDSA_Q << 15) - 1,       1 - (FNDSA_Q << 15),
                                   TRANSFORMED * TRANSFORMED, -TRANSFORMED * TRANSFORMED,
                                   0,                         1,
                                   -1,                        65536,
                                   -65536};
    for (size_t i = 0; i < COUNT(wide); i++) {
        const int16_t quotient = fndsa_montgomery(wide[i]);

        CHECK(residue((int64_t)quotient * 65536) == residue(wide[i]));
        CHECK(quotient < FNDSA_Q && quotient > -FNDSA_Q);
    }
    CHECK(fndsa_multiply(TRANSFORMED, -TRANSFORMED) ==
          fndsa_montgomery(-TRANSFORMED * TRANSFORMED));
}

// What the decoders and the hash make of every vector.
static void test_decoding(void)
{
    static uint8_t message[1024];

    for (size_t i = 0; i < COUNT(fndsa_vectors); i++) {
        const struct fndsa_vector *const vector = &fndsa_vectors[i];
        const size_t message_len = unhex(message, sizeof message, vector->message);

        for (unsigned before = 0; before < 2; before++) {
            struct check_piece key = check_piece(FNDSA_PUBLIC_KEY_BYTES, before != 0);
            struct check_piece signature = check_piece(FNDSA_SIGNATURE_BYTES, before != 0);
            struct check_piece s2_bytes = check_piece(FNDSA_S2_BYTES, before != 0);
            struct fndsa_poly f;

            CHECK(unhex(key.at, FNDSA_PUBLIC_KEY_BYTES, vector->key) == FNDSA_PUBLIC_KEY_BYTES);
            CHECK(unhex(signature.at, FNDSA_SIGNATURE_BYTES, vector->signature) ==
                  FNDSA_SIGNATURE_BYTES);
            memcpy(s2_bytes.at, signature.at + FNDSA_S2_AT, FNDSA_S2_BYTES);

            memset(&f, 0x5c, sizeof f);
            CHECK(fndsa_decode_key(&f, key.at) == (vector->h[0] != '\0'));
            CHECK(vector->h[0] == '\0' || (is(&f, vector->h) && within(&f, FNDSA_Q / 2)));

            memset(&f, 0x5c, sizeof f);
            CHECK(fndsa_decode_s2(&f, s2_bytes.at) == (vector->s2[0] != '\0'));
            CHECK(vector->s2[0] == '\0' || (is(&f, vector->s2) && within(&f, FNDSA_LARGEST)));

            memset(&f, 0x5c, sizeof f);
            fndsa_hash(&f, signature.at + 1, message, message_len);
            CHECK(is(&f, vector->c));

            check_piece_free(&key);
            check_piece_free(&signature);
            check_piece_free(&s2_bytes);
        }
    }
}

// The decoders on the changes of vectors.h, and a key under every first
// byte.
static void test_changed(void)
{
    struct check_piece key = check_piece(FNDSA_PUBLIC_KEY_BYTES, false);
    struct check_piece signature = check_piece(FNDSA_SIGNATURE_BYTES, false);
    struct fndsa_poly f;
    size_t refused = 0;

    for (size_t i = 0; i < COUNT(fndsa_changes); i++) {
        const struct fndsa_change *const change = &fndsa_changes[i];
        const struct fndsa_vector *const vector = &fndsa_vectors[change->vector];
        uint8_t *const part = change->part == 0 ? key.at : signature.at;

        CHECK(unhex(key.at, FNDSA_PUBLIC_KEY_BYTES, vector->key) == FNDSA_PUBLIC_KEY_BYTES);
        CHECK(unhex(signature.at, FNDSA_SIGNATURE_BYTES, vector->signature) ==
              FNDSA_SIGNATURE_BYTES);
        if (change->part == 2) {
            CHECK(change->read);
            continue;
        }
        for (size_t at = 0; at < sizeof change->mask; at++) {
            if (change->mask[at] != 0) {
                part[change->at + at] ^= change->mask[at];
            }
        }
        if (change->part == 0) {
            CHECK(fndsa_decode_key(&f, key.at) == change->read);
        } else {
            CHECK(fndsa_decode_s2(&f, signature.at + FNDSA_S2_AT) == change->read);
        }
        refused += !change->read;
    }
    // Changes that leave nothing to read are among them.
    CHECK(refused >= 12);

    CHECK(unhex(key.at, FNDSA_PUBLIC_KEY_BYTES, fndsa_vectors[0].key) == FNDSA_PUBLIC_KEY_BYTES);
    for (unsigned first = 0; first < 256; first++) {
        key.at[0] = (uint8_t)first;
        CHECK(fndsa_decode_key(&f, key.at) == (first == FNDSA_KEY_HEADER));
    }
    check_piece_free(&key);
    check_piece_free(&signature);
}

// The back end is the one of the processor, and each is made of its own
// functions.
static void test_selection(void)
{
    const struct fndsa_backend *const backend = fndsa_select();

    CHECK(fndsa_portable.ntt == fndsa_ntt_portable &&
          fndsa_portable.ntt_inverse == fndsa_ntt_inverse_portable &&
          fndsa_portable.pointwise == fndsa_pointwise_portable);
#if defined(CPU_X86_64)
    CHECK(backend == ((cpu_features() & CPU_AVX2) != 0 ? &fndsa_avx2 : &fndsa_portable));
    CHECK(fndsa_avx2.ntt == fndsa_ntt_avx2 && fndsa_avx2.ntt_inverse == fndsa_ntt_inverse_avx2 &&
          fndsa_avx2.pointwise == fndsa_pointwise_avx2);
#else
    CHECK(backend == &fndsa_portable);
#endif
}

// The hash alone, of a nonce and a message that lie against pages that may
// not be touched.
static void test_hash(void)
{
    static uint8_t message[1024];

    for (size_t i = 0; i < COUNT(fndsa_hash_vectors); i++) {
        const struct fndsa_hash_vector *const vector = &fndsa_hash_vectors[i];
        const size_t message_len = unhex(message, sizeof message, vector->message);

        for (unsigned before = 0; before < 2; before++) {
            struct check_piece nonce = check_piece(FNDSA_NONCE_BYTES, before != 0);
            struct check_piece given = check_piece(message_len, before != 0);
            struct fndsa_poly c;

            CHECK(unhex(nonce.at, FNDSA_NONCE_BYTES, vector->nonce) == FNDSA_NONCE_BYTES);
            if (message_len != 0) {
                memcpy(given.at, message, message_len);
            }
            memset(&c, 0x5c, sizeof c);
            fndsa_hash(&c, nonce.at, given.at, message_len);
            CHECK(is(&c, vector->c));
            for (size_t j = 0; j < FNDSA_N; j++) {
                if (c.c[j] < 0 || c.c[j] >= FNDSA_Q) {
                    CHECK(false);
                }
            }
            check_piece_free(&nonce);
            check_piece_free(&given);
        }
    }
}

// The value of a polynomial at the root that stands at place j, by the
// rule of Horner.
static int32_t value_at(const struct fndsa_poly *f, unsigned j)
{
    const int32_t root = power(ROOT, 2 * reversed(j) + 1);
    int32_t value = 0;

    for (size_t i = FNDSA_N; i-- > 0;) {
        value = residue((int64_t)value * root + f->c[i]);
    }
    return value;
}

// Coefficient k of a product modulo x^1024 + 1, term by term.
static int32_t product_at(const struct fndsa_poly *a, const struct fndsa_poly *b, size_t k)
{
    int64_t sum = 0;

    for (size_t i = 0; i < FNDSA_N; i++) {
        const size_t j = (k + FNDSA_N - i) % FNDSA_N;
        const int64_t term = (int64_t)a->c[i] * b->c[j];

        sum += i <= k ? term : -term;
    }
    return residue(sum);
}

// The transforms: the values of a polynomial at the roots, and the product
// of two polynomials through them, by the back end in use and by the
// portable one.
static void test_transforms(void)
{
    static const unsigned places[] = {0, 1, 2, 511, 512, 1023};
    const struct fndsa_backend *const backend = fndsa_select();

    for (unsigned number = 0; number < FNDSA_POLYNOMIALS; number++) {
        struct fndsa_poly f;
        struct fndsa_poly values;
        struct fndsa_poly portable;

        polynomial(&f, number);
        values = f;
        portable = f;
        backend->ntt(&values);
        fndsa_ntt_portable(&portable);
        CHECK(same(&values, &portable));
        CHECK(within(&values, TRANSFORMED));
        for (size_t i = 0; i < COUNT(places); i++) {
            CHECK(residue(values.c[places[i]]) == value_at(&f, places[i]));
        }
        canonical(&values);
        CHECK(is(&values, fndsa_values[number]));
    }

    for (size_t i = 0; i < COUNT(fndsa_products); i++) {
        struct fndsa_poly a;
        struct fndsa_poly b;
        struct fndsa_poly fa;
        struct fndsa_poly fb;
        struct fndsa_poly product;
        struct fndsa_poly shifted;
        struct fndsa_poly portable;

        CHECK(fndsa_products[i].first < FNDSA_POLYNOMIALS &&
              fndsa_products[i].second < FNDSA_POLYNOMIALS);
        polynomial(&a, fndsa_products[i].first);
        polynomial(&b, fndsa_products[i].second);
        fa = a;
        fb = b;
        backend->ntt(&fa);
        backend->ntt(&fb);
        product = fa;
        portable = fa;
        backend->pointwise(&product, &fb);
        fndsa_pointwise_portable(&portable, &fb);
        CHECK(same(&product, &portable));
        for (size_t j = 0; j < FNDSA_N; j++) {
            // The same residues, as far from zero as 16 bits hold them: the
            // inverse takes numbers of any size.
            int32_t far = product.c[j];

            while (j % 2 == 0 && far + FNDSA_Q <= INT16_MAX) {
                far += FNDSA_Q;
            }
            while (j % 2 == 1 && far - FNDSA_Q >= INT16_MIN) {
                far -= FNDSA_Q;
            }
            shifted.c[j] = (int16_t)far;
        }
        portable = shifted;
        backend->ntt_inverse(&product);
        backend->ntt_inverse(&shifted);
        fndsa_ntt_inverse_portable(&portable);
        CHECK(same(&shifted, &portable));
        CHECK(within(&product, RESTORED) && within(&shifted, RESTORED));
        CHECK(residue(product.c[0]) == product_at(&a, &b, 0));
        CHECK(residue(product.c[1]) == product_at(&a, &b, 1));
        CHECK(residue(product.c[FNDSA_N - 1]) == product_at(&a, &b, FNDSA_N - 1));
        canonical(&product);
        canonical(&shifted);
        CHECK(is(&product, fndsa_products[i].product));
        CHECK(is(&shifted, fndsa_products[i].product));
    }
}

// A reduction of a polynomial leaves every residue and no number above
// 6145 in size, and that of AVX2 leaves the numbers of the portable one:
// for 64 polynomials that hold every number of 16 bits between them.
static void test_reduce(void)
{
    bool right = true;

    for (int32_t first = INT16_MIN; first <= INT16_MAX; first += (int32_t)FNDSA_N) {
        struct fndsa_poly f;
        struct fndsa_poly reduced;

        for (size_t j = 0; j < FNDSA_N; j++) {
            f.c[j] = (int16_t)(first + (int32_t)j);
        }
        reduced = f;
        fndsa_reduce_portable(&reduced);
        for (size_t j = 0; j < FNDSA_N; j++) {
            right &= residue(reduced.c[j]) == residue(f.c[j]);
        }
        right &= within(&reduced, REDUCED);
#if defined(CPU_X86_64)
        if (cpu_features() & CPU_AVX2) {
            fndsa_reduce_avx2(&f);
            right &= same(&f, &reduced);
        }
#endif
    }
    CHECK(right);
}

void test_fndsa_parts(void)
{
    test_constants();
    test_reductions();
    test_reduce();
    test_selection();
    test_decoding();
    test_changed();
    test_hash();
    test_transforms();
}
