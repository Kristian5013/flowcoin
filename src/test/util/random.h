// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Deterministic pseudo-random test data.

#ifndef FLOWCOIN_TEST_UTIL_RANDOM_H
#define FLOWCOIN_TEST_UTIL_RANDOM_H

#include <crypto/sha3.h>
#include <util/strencodings.h>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace flow::test {

/** A deterministic stream of test bytes: SHAKE128(label). The same label gives the same stream. */
class TestRng
{
public:
    explicit TestRng(std::string_view label) { m_xof.Write(StringBytes(label)); }

    std::vector<uint8_t> Next(size_t len)
    {
        std::vector<uint8_t> out(len);
        m_xof.Squeeze(out);
        return out;
    }

    void Fill(std::span<uint8_t> out) { m_xof.Squeeze(out); }

    /** A value in [low, high]; the bias of the reduction does not matter here. */
    int32_t Between(int32_t low, int32_t high)
    {
        const uint32_t span = static_cast<uint32_t>(high - low) + 1;
        return low + static_cast<int32_t>(Word() % span);
    }

    /** A value in [0, n) for n > 0; biased slightly, which does not matter here. */
    size_t Below(size_t n) { return static_cast<size_t>(Word64() % n); }

    uint32_t Word()
    {
        uint8_t b[4];
        m_xof.Squeeze(b);
        return uint32_t{b[0]} | uint32_t{b[1]} << 8 | uint32_t{b[2]} << 16 | uint32_t{b[3]} << 24;
    }

    uint64_t Word64() { return uint64_t{Word()} | uint64_t{Word()} << 32; }

private:
    crypto::SHAKE128 m_xof;
};

} // namespace flow::test

#endif // FLOWCOIN_TEST_UTIL_RANDOM_H
