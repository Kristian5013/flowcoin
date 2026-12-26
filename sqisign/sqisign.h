// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#ifndef SQISIGN_SQISIGN_H
#define SQISIGN_SQISIGN_H

#include <stddef.h>
#include <stdint.h>

// SQIsign in the parameters that its specification calls NIST-V (version
// 3.0, the submission to the third round of NIST's call for additional
// signatures): the prime 17 * 2^664 - 1, a challenge of 256 bits and a
// response of degree 2^400.
//
// A public key is a supersingular elliptic curve, as the coefficient A of
// its equation, and a hint for a basis of its points. A signature is
// another such curve, four numbers that say how a basis moves, the
// challenge, and two more hints. To verify is to compute an isogeny in
// dimension two from them, which exists only if the signer knew the
// endomorphisms of the curve of the key, and to hash what it leads to.
//
// Verification works with what a signature and a key hold, which is
// public, and takes steps by it.
//
// This header is all that the rest of FlowCoin sees of the library. The
// library is a directory for each of its parts: `field`, the numbers
// modulo the prime and the field of its square; `curve`, the elliptic
// curves, their points and the isogenies between them; `theta`, the
// isogenies of dimension two; and `verify`, the verification.

enum : size_t {
    SQISIGN_PUBLIC_BYTES = 169,
    SQISIGN_SIGNATURE_BYTES = 406,
    SQISIGN_WORK_BYTES = 45416,
};

// The memory that a verification works in, which is more than a function
// here keeps on its stack. What it holds between two calls means nothing,
// and nothing but the library reads it.
struct sqisign_work {
    alignas(8) unsigned char bytes[SQISIGN_WORK_BYTES];
};

// Whether a signature is one of a message under a public key (algorithm
// 3.24). Bytes that are no key or no signature are none: an element of
// the field that is not below the prime, a coefficient of no curve, a
// number of the matrix of 2^402 or more, and of a matrix and minus it the
// one that is not the lesser. message may be null if len is zero.
[[nodiscard]] bool sqisign_verify(struct sqisign_work *work,
                                  const uint8_t key[static SQISIGN_PUBLIC_BYTES],
                                  const uint8_t *message, size_t len,
                                  const uint8_t signature[static SQISIGN_SIGNATURE_BYTES]);

#endif
