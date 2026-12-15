// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Proof-of-work tests (pow.h): the cases of Bitcoin Core's
// src/test/pow_tests.cpp, and the target's bounds.

#include <test/util/framework.h>

#include <arith_uint256.h>
#include <consensus/params.h>
#include <pow.h>
#include <uint256.h>

#include <cstdint>
#include <optional>
#include <string>

using namespace flow;

namespace {

/** Bitcoin's pow_limit, 0x00000000ffff0000...: exactly what the compact 0x1d00ffff encodes. */
consensus::Params BitcoinLimit()
{
    consensus::Params params;
    params.pow_limit = uint256::FromHex("00000000ffff" + std::string(52, '0')).value();
    return params;
}

uint256 One()
{
    uint256 one;
    one.data()[31] = 0x01;
    return one;
}

} // namespace

FLOW_TEST(pow, bitcoin_core_cases)
{
    // CheckProofOfWork_test_* in Bitcoin Core: each target fails whatever the hash.
    const consensus::Params params = BitcoinLimit();
    const arith_uint256 limit = UintToArith256(params.pow_limit);
    FLOW_CHECK(!CheckProofOfWork(One(), limit.GetCompact(true), params));              // negative
    FLOW_CHECK(!CheckProofOfWork(One(), ~uint32_t{0x00800000}, params));               // overflows
    FLOW_CHECK(!CheckProofOfWork(One(), (limit * 2).GetCompact(), params));            // easier than the limit
    FLOW_CHECK(!CheckProofOfWork(ArithToUint256(limit * 2), limit.GetCompact(), params)); // hash above target
    FLOW_CHECK(!CheckProofOfWork(uint256{}, arith_uint256{0}.GetCompact(), params));   // zero
}

FLOW_TEST(pow, invalid_targets_with_valid_values)
{
    // Under a regtest-like limit, the bits of an invalid target can still
    // decode to a value below the limit; only the flags reject them.
    consensus::Params params;
    params.pow_limit = uint256::FromHex("7fffff" + std::string(58, '0')).value();
    FLOW_CHECK(DeriveTarget(0x207fffff, params.pow_limit) == UintToArith256(params.pow_limit));

    // 2^256 + 2^240, which wraps around to 2^240.
    arith_uint256 wrapped;
    bool overflow = false;
    wrapped.SetCompact(0x21010001, nullptr, &overflow);
    FLOW_CHECK(overflow && wrapped == arith_uint256{1} << 240);
    FLOW_CHECK(DeriveTarget(0x21010001, params.pow_limit) == std::nullopt);
    FLOW_CHECK(!CheckProofOfWork(uint256{}, 0x21010001, params));

    // The limit itself, with the sign bit set.
    FLOW_CHECK(DeriveTarget(0x20ffffff, params.pow_limit) == std::nullopt);
    FLOW_CHECK(!CheckProofOfWork(uint256{}, 0x20ffffff, params));
}

FLOW_TEST(pow, target_bounds)
{
    // A hash equal to the target meets it; one more does not.
    const consensus::Params params = BitcoinLimit();
    const uint32_t bits = 0x1c0fffff;
    arith_uint256 target;
    target.SetCompact(bits);
    FLOW_CHECK(CheckProofOfWork(ArithToUint256(target), bits, params));
    FLOW_CHECK(!CheckProofOfWork(ArithToUint256(target + 1), bits, params));
    FLOW_CHECK(CheckProofOfWork(uint256{}, bits, params));
    FLOW_CHECK(DeriveTarget(bits, params.pow_limit) == target);

    // The limit itself is a valid target; the next compact value up is not.
    FLOW_CHECK(DeriveTarget(0x1d00ffff, params.pow_limit) == UintToArith256(params.pow_limit));
    FLOW_CHECK(DeriveTarget(0x1d010000, params.pow_limit) == std::nullopt);
    // The smallest valid target, 1.
    FLOW_CHECK(DeriveTarget(0x01010000, params.pow_limit) == arith_uint256{1});
    FLOW_CHECK(CheckProofOfWork(One(), 0x01010000, params));
    FLOW_CHECK(!CheckProofOfWork(ArithToUint256(arith_uint256{2}), 0x01010000, params));
}
