// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "sqisign/sqisign.h"

#include "base/bytes.h"
#include "crypto/keccak.h"

#include <string.h>

enum : size_t {
    // The bits of a challenge, and the bytes that hold them.
    SQISIGN_CHALLENGE = 256,
    SQISIGN_CHALLENGE_BYTES = SQISIGN_CHALLENGE / 8,
    // The steps of the isogeny of a response, and the bytes of a number
    // of the matrix, which is below four times 2 to that many.
    SQISIGN_RESPONSE = THETA_LENGTH,
    SQISIGN_NUMBER_BYTES = 51,
    // The two bits more that the points of a kernel have of order.
    SQISIGN_EXTRA = 2,
    // Where the parts of a signature lie.
    SQISIGN_AT_MATRIX = FP2_BYTES,
    SQISIGN_AT_CHALLENGE = SQISIGN_AT_MATRIX + 4 * SQISIGN_NUMBER_BYTES,
    SQISIGN_AT_HINTS = SQISIGN_AT_CHALLENGE + SQISIGN_CHALLENGE_BYTES,
};

static_assert(SQISIGN_AT_HINTS + 2 == SQISIGN_SIGNATURE_BYTES);
static_assert(SQISIGN_PUBLIC_BYTES == FP2_BYTES + 1);
static_assert(8 * SQISIGN_NUMBER_BYTES >= SQISIGN_RESPONSE + SQISIGN_EXTRA);
static_assert(SQISIGN_NUMBER_BYTES <= 8 * CURVE_SCALAR_LIMBS);

// A number from so many bytes, the lowest first.
static void sqisign_number(uint64_t number[static CURVE_SCALAR_LIMBS], const uint8_t *bytes,
                           size_t len)
{
    uint8_t whole[8 * CURVE_SCALAR_LIMBS] = {0};

    memcpy(whole, bytes, len);
    for (size_t i = 0; i < CURVE_SCALAR_LIMBS; i++) {
        number[i] = load64_le(whole + 8 * i);
    }
}

// The four numbers of a matrix from the bytes of a signature. Returns
// false for a number that is not below 2^402, and for a matrix that is
// not the one of itself and minus itself that is written: that whose
// first number other than nothing and 2^401 is below 2^401 (algorithm
// 3.10).
static bool sqisign_matrix(uint64_t numbers[static 4][CURVE_SCALAR_LIMBS], const uint8_t *bytes)
{
    enum : size_t { TOP = SQISIGN_RESPONSE + SQISIGN_EXTRA - 1 };
    bool lesser = false;

    for (size_t k = 0; k < 4; k++) {
        uint64_t high;
        uint64_t below = 0;

        // What the number has from the bit of 2^401 on, and below it.
        sqisign_number(numbers[k], bytes + k * SQISIGN_NUMBER_BYTES, SQISIGN_NUMBER_BYTES);
        high = numbers[k][TOP / 64] >> TOP % 64;
        if (high > 1) {
            return false;
        }
        for (size_t i = 0; i < TOP / 64; i++) {
            below |= numbers[k][i];
        }
        below |= numbers[k][TOP / 64] & ((UINT64_C(1) << TOP % 64) - 1);
        // The bit of 2^401 with a bit below it: more than 2^401.
        if (!lesser && high == 1 && below != 0) {
            return false;
        }
        lesser = lesser || (high == 0 && below != 0);
    }
    return true;
}

bool sqisign_verify(struct sqisign_work *work, const uint8_t key[static SQISIGN_PUBLIC_BYTES],
                    const uint8_t *message, size_t len,
                    const uint8_t signature[static SQISIGN_SIGNATURE_BYTES])
{
    static const uint8_t name[3] = {'S', 'Q', 'I'};
    const uint8_t *challenge_bytes = signature + SQISIGN_AT_CHALLENGE;
    struct keccak sponge;
    struct curve of_key;
    struct curve auxiliary;
    struct curve challenged;
    struct curve committed;
    struct curve_point point;
    struct fp2 a;
    uint64_t numbers[4][CURVE_SCALAR_LIMBS];
    uint64_t challenge[CURVE_SCALAR_LIMBS];
    uint8_t encoded[FP2_BYTES];
    uint8_t digest[SQISIGN_CHALLENGE_BYTES];

    if (!sqisign_matrix(numbers, signature + SQISIGN_AT_MATRIX)) {
        return false;
    }
    if (!fp2_decode(&a, key) || !curve_set(&of_key, &a)) {
        return false;
    }
    if (!fp2_decode(&a, signature) || !curve_set(&auxiliary, &a)) {
        return false;
    }

    // The curve of the challenge: from the curve of the key by the
    // isogeny of degree 2^256 whose kernel the challenge names, as four
    // times P + [challenge]Q of the basis that the key's hint gives.
    curve_basis_from_hint(&work->basis, &of_key, SQISIGN_CHALLENGE + SQISIGN_EXTRA,
                          key[FP2_BYTES]);
    sqisign_number(challenge, challenge_bytes, SQISIGN_CHALLENGE_BYTES);
    if (!curve_ladder(&point, challenge, SQISIGN_CHALLENGE, &work->basis, &of_key) ||
        !curve_isogeny(&challenged, &point, &of_key, SQISIGN_CHALLENGE + SQISIGN_EXTRA)) {
        return false;
    }

    // The kernel of the response: two points of the curve of the
    // challenge, which the matrix makes of its basis, each with a point
    // of the basis of the auxiliary curve.
    curve_basis_from_hint(&work->basis, &challenged, SQISIGN_RESPONSE + SQISIGN_EXTRA,
                          signature[SQISIGN_AT_HINTS + 1]);
    if (!curve_combine(&work->kernel[0], numbers[0], numbers[2], SQISIGN_RESPONSE + SQISIGN_EXTRA,
                       &work->basis, &challenged) ||
        !curve_combine(&work->kernel[2], numbers[1], numbers[3], SQISIGN_RESPONSE + SQISIGN_EXTRA,
                       &work->basis, &challenged)) {
        return false;
    }
    curve_basis_from_hint(&work->basis, &auxiliary, SQISIGN_RESPONSE + SQISIGN_EXTRA,
                          signature[SQISIGN_AT_HINTS]);
    work->kernel[1] = work->basis.p;
    work->kernel[3] = work->basis.q;
    if (!theta_chain(&committed, &work->chain, &challenged, &auxiliary, work->kernel,
                     SQISIGN_RESPONSE)) {
        return false;
    }

    // The challenge is the digest of the key, of the curve that the
    // response leads to, and of the message.
    fp2_encode(encoded, &committed.a);
    shake256_init(&sponge);
    keccak_absorb(&sponge, name, sizeof name);
    keccak_absorb(&sponge, key, SQISIGN_PUBLIC_BYTES);
    keccak_absorb(&sponge, encoded, sizeof encoded);
    keccak_absorb(&sponge, message, len);
    keccak_squeeze(&sponge, digest, sizeof digest);
    return memcmp(digest, challenge_bytes, sizeof digest) == 0;
}
