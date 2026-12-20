// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "bytes.h"

#include "check.h"
#include "suites.h"

void test_bytes(void)
{
    static const uint8_t bytes[8] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef};
    const uint64_t value = 0xefcdab8967452301;

    CHECK(load64_le(bytes) == value);

    // At every alignment, with the bytes on either side left alone.
    for (size_t offset = 0; offset < 8; offset++) {
        uint8_t buffer[24];
        uint8_t expected[24];

        for (size_t i = 0; i < sizeof buffer; i++) {
            buffer[i] = expected[i] = (uint8_t)(0xa0 + i);
        }
        for (size_t i = 0; i < 8; i++) {
            expected[offset + i] = bytes[i];
        }
        store64_le(buffer + offset, value);
        CHECK_BYTES(buffer, expected, sizeof buffer);
        CHECK(load64_le(buffer + offset) == value);
    }
}
