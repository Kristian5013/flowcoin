// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#ifndef FNDSA_H
#define FNDSA_H

#include <stddef.h>
#include <stdint.h>

// FN-DSA-1024: Falcon with 1024 coefficients, the signature on NTRU
// lattices that NIST chose for its standard FIPS 206, in security category
// 5. It is the signature of FlowCoin.
//
// The standard is not published. What is implemented is version 1.2 of
// Falcon's specification, of 1 October 2020, the text of the submission
// that NIST chose: verification as its algorithm 16, a public key as its
// section 3.11.4, and a signature as its section 3.11.3 in the padded
// form, which has one length.
//
// A key or a signature is written in one way. A signature has
// FNDSA_SIGNATURE_BYTES bytes, and those that follow its last coefficient
// are zero. A coefficient of it is at most 2047 in size: the code of
// Falcon's authors has that bound, and algorithm 18 states none.
//
// Verification handles public values only. Its time depends on them, and
// it clears nothing.

enum : size_t {
    FNDSA_PUBLIC_KEY_BYTES = 1793,
    FNDSA_SIGNATURE_BYTES = 1280,
};

// Returns whether sig is a signature of the message under the public key.
// msg may be null where its length is zero.
[[nodiscard]] bool fndsa_verify(const uint8_t pk[static FNDSA_PUBLIC_KEY_BYTES],
                                const uint8_t *msg, size_t msg_len,
                                const uint8_t sig[static FNDSA_SIGNATURE_BYTES]);

#endif
