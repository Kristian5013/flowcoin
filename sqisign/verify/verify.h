// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#ifndef SQISIGN_VERIFY_VERIFY_H
#define SQISIGN_VERIFY_VERIFY_H

#include "sqisign/sqisign.h"
#include "sqisign/theta/theta.h"

#include <stddef.h>
#include <stdint.h>

// The verification of a signature of SQIsign (the specification, version
// 3.0, section 3.4.8), on the curves of curve.h and the isogenies of
// theta.h. sqisign.h says what a caller is told of a key and a signature;
// here is what the memory of a caller is to the verification.

// The memory that a verification works in, which is more than a function
// here keeps on its stack. What it holds between two calls means nothing.
struct verify_work {
    struct theta_work chain;
    struct curve_basis basis;
    struct curve_point kernel[4];
};

// Algorithm 3.24: whether a signature is one of a message under a public
// key, as sqisign_verify() answers.
[[nodiscard]] bool verify_signature(struct verify_work *work,
                                    const uint8_t key[static SQISIGN_PUBLIC_BYTES],
                                    const uint8_t *message, size_t len,
                                    const uint8_t signature[static SQISIGN_SIGNATURE_BYTES]);

#endif
