// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "sqisign/sqisign.h"

#include "sqisign/verify/verify.h"

// What the library offers, on its parts. The memory that a caller gives is
// that of the part that works in it.
static_assert(sizeof(struct verify_work) == SQISIGN_WORK_BYTES);
static_assert(alignof(struct verify_work) <= alignof(struct sqisign_work));

bool sqisign_verify(struct sqisign_work *work, const uint8_t key[static SQISIGN_PUBLIC_BYTES],
                    const uint8_t *message, size_t len,
                    const uint8_t signature[static SQISIGN_SIGNATURE_BYTES])
{
    return verify_signature((struct verify_work *)(void *)work->bytes, key, message, len,
                            signature);
}
