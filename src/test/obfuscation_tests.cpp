// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Obfuscation tests (util/obfuscation.h): the masking against a byte-by-byte
// reference at every offset into the key, a stream masked in pieces at their
// offsets, and the key of zeros.

#include <test/util/framework.h>
#include <test/util/primitives.h>
#include <test/util/random.h>

#include <util/obfuscation.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>

using namespace flow;
using namespace flow::test;

FLOW_TEST(obfuscation, against_byte_by_byte)
{
    // The byte at stream position offset + i meets key[(offset + i) % 8],
    // for every offset into the key and lengths across the word boundaries;
    // masking twice gives the data back.
    TestRng rng{"obfuscation"};
    const Bytes key = rng.Next(8);
    const Obfuscation obfuscation{std::span<const uint8_t, 8>{key.data(), 8}};
    FLOW_CHECK(static_cast<bool>(obfuscation));
    for (size_t offset = 0; offset < 20; ++offset) {
        for (size_t size = 0; size < 70; ++size) {
            const Bytes data = rng.Next(size);
            Bytes expected = data;
            for (size_t i = 0; i < size; ++i) expected[i] ^= key[(offset + i) % 8];
            Bytes masked = data;
            obfuscation(masked, offset);
            FLOW_CHECK(masked == expected);
            obfuscation(masked, offset);
            FLOW_CHECK(masked == data);
        }
    }
}

FLOW_TEST(obfuscation, pieces_and_zero_key)
{
    // A stream masked in pieces, each at its own offset, is the stream masked
    // at once, as a file is read and written a piece at a time. The key of
    // zeros masks nothing.
    TestRng rng{"obfuscation pieces"};
    const Bytes key = rng.Next(8);
    const Obfuscation obfuscation{std::span<const uint8_t, 8>{key.data(), 8}};
    const Bytes stream = rng.Next(1000);
    Bytes whole = stream;
    obfuscation(whole);
    Bytes pieces = stream;
    for (size_t pos = 0; pos < pieces.size();) {
        const size_t size = std::min(1 + rng.Below(50), pieces.size() - pos);
        obfuscation(std::span{pieces}.subspan(pos, size), pos);
        pos += size;
    }
    FLOW_CHECK(pieces == whole);
    const Obfuscation none;
    FLOW_CHECK(!none);
    Bytes same = stream;
    none(same, 3);
    FLOW_CHECK(same == stream);
}
