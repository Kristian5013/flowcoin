// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Proof-of-work tests (pow.h): the cases of Bitcoin Core's
// src/test/pow_tests.cpp and the target's bounds; ASERT against Bitcoin
// Cash's aserti3-2d vectors (src/test/data/asert_vectors.txt) and at its
// bounds; and the schedule from the genesis block.

#include <test/util/chain.h>
#include <test/util/framework.h>
#include <test/util/random.h>

#include <arith_uint256.h>
#include <chain.h>
#include <consensus/params.h>
#include <kernel/chainparams.h>
#include <pow.h>
#include <uint256.h>

#include <test/data/asert_vectors.h>

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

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

constexpr int64_t HALF_LIFE{172'800};

/** Mainnet's limit, 0x1d00ffff, which the limit of the aserti3-2d vectors also encodes. */
arith_uint256 Limit() { return UintToArith256(BitcoinLimit().pow_limit); }

template <typename T>
T Parse(std::string_view text, int base = 10)
{
    T value{};
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value, base);
    if (error != std::errc{} || end != text.data() + text.size()) std::abort();
    return value;
}

/** The lines of a vector file that are not comments, each split at its spaces. */
std::vector<std::vector<std::string_view>> Lines(std::string_view text)
{
    std::vector<std::vector<std::string_view>> lines;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t end = text.find('\n', pos);
        if (end == std::string_view::npos) end = text.size();
        const std::string_view line = text.substr(pos, end - pos);
        pos = end + 1;
        if (line.empty() || line.front() == '#') continue;
        std::vector<std::string_view> tokens;
        for (size_t start = 0; start < line.size();) {
            size_t space = line.find(' ', start);
            if (space == std::string_view::npos) space = line.size();
            tokens.push_back(line.substr(start, space - start));
            start = space + 1;
        }
        lines.push_back(std::move(tokens));
    }
    return lines;
}

/** Mainnet's parameters, for a chain whose genesis block the test chooses. */
consensus::Params MainParams() { return ChainParams::Main()->GetConsensus(); }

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

FLOW_TEST(pow, asert_bitcoin_cash_vectors)
{
    // Each run's anchor, then blocks after it, each with the bits of its child.
    const std::string_view text{reinterpret_cast<const char*>(test::data::asert_vectors.data()),
                                test::data::asert_vectors.size()};
    arith_uint256 ref_target;
    uint64_t anchor_height = 0;
    int64_t anchor_parent_time = 0;
    size_t runs = 0;
    size_t blocks = 0;
    size_t mismatches = 0;
    for (const std::vector<std::string_view>& line : Lines(text)) {
        if (line.at(0) == "run") {
            anchor_height = Parse<uint64_t>(line.at(2));
            anchor_parent_time = Parse<int64_t>(line.at(3));
            ref_target.SetCompact(Parse<uint32_t>(line.at(4), 16));
            ++runs;
            continue;
        }
        // Bitcoin Cash's schedule continues from the anchor's parent.
        const auto blocks_since_parent = static_cast<int64_t>(Parse<uint64_t>(line.at(0)) - anchor_height + 1);
        const int64_t error = Parse<int64_t>(line.at(1)) - anchor_parent_time - 600 * blocks_since_parent;
        if (CalculateASERT(ref_target, error, HALF_LIFE, Limit()).GetCompact() != Parse<uint32_t>(line.at(2), 16)) {
            ++mismatches;
        }
        ++blocks;
    }
    FLOW_CHECK_EQUAL(runs, 12u);
    FLOW_CHECK_EQUAL(blocks, 14'000u);
    FLOW_CHECK_EQUAL(mismatches, 0u);
}

FLOW_TEST(pow, asert_half_lives)
{
    // On schedule, the anchor's own target; each half-life behind doubles
    // it and each one ahead halves it, exactly.
    const arith_uint256 limit = Limit();
    const arith_uint256 ref = limit >> 20;
    FLOW_CHECK(CalculateASERT(ref, 0, HALF_LIFE, limit) == ref);
    for (int64_t k = 1; k <= 20; ++k) {
        FLOW_CHECK(CalculateASERT(ref, k * HALF_LIFE, HALF_LIFE, limit) == ref << static_cast<unsigned int>(k));
        FLOW_CHECK(CalculateASERT(ref, -k * HALF_LIFE, HALF_LIFE, limit) == ref >> static_cast<unsigned int>(k));
    }
    FLOW_CHECK(CalculateASERT(ref, 21 * HALF_LIFE, HALF_LIFE, limit) == limit);

    // Half a half-life: the factor 92674 / 65536, within 0.009% of the
    // square root of 2.
    FLOW_CHECK(CalculateASERT(ref, HALF_LIFE / 2, HALF_LIFE, limit) == ref * 92674 >> 16);
    FLOW_CHECK(CalculateASERT(ref, -HALF_LIFE / 2, HALF_LIFE, limit) == ref * 92674 >> 17);
}

FLOW_TEST(pow, asert_rounds_toward_zero)
{
    // The exponent error * 65536 / half_life rounds toward zero: -1 and -2
    // seconds give the exponent 0, -3 gives -1, that is a shift of -1 and
    // the fraction 65535, whose factor is 131071.
    const arith_uint256 limit = Limit();
    const arith_uint256 ref = limit >> 20;
    FLOW_CHECK(CalculateASERT(ref, -1, HALF_LIFE, limit) == ref);
    FLOW_CHECK(CalculateASERT(ref, -2, HALF_LIFE, limit) == ref);
    FLOW_CHECK(CalculateASERT(ref, -3, HALF_LIFE, limit) == ref * 131071 >> 17);
    FLOW_CHECK(CalculateASERT(ref, 2, HALF_LIFE, limit) == ref);
    FLOW_CHECK(CalculateASERT(ref, 3, HALF_LIFE, limit) == ref * 65537 >> 16);
}

FLOW_TEST(pow, asert_bounds)
{
    const arith_uint256 limit = Limit();
    const arith_uint256 one{1};
    constexpr int64_t MIN{std::numeric_limits<int64_t>::min()};
    constexpr int64_t MAX{std::numeric_limits<int64_t>::max()};

    // Never easier than the limit, even when the target would need more
    // than 256 bits, and never below 1.
    for (int64_t half_lives : {1, 17, 33, 40, 239, 240, 241, 300}) {
        FLOW_CHECK(CalculateASERT(limit, half_lives * HALF_LIFE, HALF_LIFE, limit) == limit);
        FLOW_CHECK(CalculateASERT(one, -half_lives * HALF_LIFE, HALF_LIFE, limit) == one);
    }
    FLOW_CHECK(CalculateASERT(one, 223 * HALF_LIFE, HALF_LIFE, limit) == one << 223);
    FLOW_CHECK(CalculateASERT(one, 224 * HALF_LIFE, HALF_LIFE, limit) == limit);
    FLOW_CHECK(CalculateASERT(limit, -223 * HALF_LIFE, HALF_LIFE, limit) == limit >> 223);
    FLOW_CHECK(CalculateASERT(limit, -224 * HALF_LIFE, HALF_LIFE, limit) == one);

    // Errors far beyond what any chain reaches, down to the ends of the
    // 64-bit range, without overflow.
    for (int64_t error : {int64_t{1} << 40, (int64_t{1} << 47) - 1, int64_t{1} << 47, MAX / 65536 + 1, MAX}) {
        FLOW_CHECK(CalculateASERT(one, error, HALF_LIFE, limit) == limit);
        FLOW_CHECK(CalculateASERT(limit, -error, HALF_LIFE, limit) == one);
    }
    FLOW_CHECK(CalculateASERT(limit, MIN, HALF_LIFE, limit) == one);

    // A target that needs exactly 257 bits, which would wrap around to 0.
    FLOW_CHECK(CalculateASERT(one << 223, 33 * HALF_LIFE, HALF_LIFE, limit) == limit);

    // The shortest and longest half-lives allowed; with the shortest, the
    // largest errors ask for shifts of more than 2^32 bits.
    FLOW_CHECK(CalculateASERT(one, 1, 1, limit) == arith_uint256{2});
    FLOW_CHECK(CalculateASERT(one, 300, 1, limit) == limit);
    FLOW_CHECK(CalculateASERT(limit, -300, 1, limit) == one);
    FLOW_CHECK(CalculateASERT(one, MAX, 1, limit) == limit);
    FLOW_CHECK(CalculateASERT(limit, MIN, 1, limit) == one);
    FLOW_CHECK(CalculateASERT(one, int64_t{1} << 38, int64_t{1} << 38, limit) == arith_uint256{2});
    FLOW_CHECK(CalculateASERT(one, MAX, int64_t{1} << 38, limit) == limit);
    FLOW_CHECK(CalculateASERT(limit, MIN, int64_t{1} << 38, limit) == one);
}

FLOW_TEST(pow, asert_is_monotonic)
{
    // A chain further behind its schedule never gets a harder target.
    test::TestRng rng{"asert monotonic"};
    const arith_uint256 limit = Limit();
    for (int round = 0; round < 50; ++round) {
        arith_uint256 ref;
        ref.SetCompact(static_cast<uint32_t>(rng.Between(0x1a00'8000, 0x1d00'ffff)) & 0xff7f'ffff);
        if (ref == 0 || ref > limit) continue;
        std::vector<int64_t> errors(200);
        for (int64_t& error : errors) error = rng.Between(-60 * 172'800, 60 * 172'800);
        std::ranges::sort(errors);
        arith_uint256 previous{0};
        for (int64_t error : errors) {
            const arith_uint256 target = CalculateASERT(ref, error, HALF_LIFE, limit);
            FLOW_CHECK(target >= previous);
            previous = target;
        }
    }
}

FLOW_TEST(pow, next_work_follows_the_schedule)
{
    // A genesis block whose target can grow, and blocks every 600 seconds.
    const consensus::Params params = MainParams();
    const uint64_t t0 = 1'797'379'200;
    const uint32_t bits0 = 0x1c0fffff;
    arith_uint256 target0;
    target0.SetCompact(bits0);
    test::IndexChain chain;
    chain.Append(t0, bits0);
    FLOW_CHECK_EQUAL(GetNextWorkRequired(chain.Tip(), params), bits0);

    // The other blocks' bits do not matter: only the genesis block's do.
    for (uint64_t height = 1; height <= 1000; ++height) chain.Append(t0 + 600 * height, 0x1d00ffff);
    FLOW_CHECK_EQUAL(GetNextWorkRequired(chain.Tip(), params), bits0);

    // A half-life behind or ahead of the schedule.
    BlockIndex& tip = chain.Tip();
    tip.time = t0 + 600 * 1000 + 172'800;
    FLOW_CHECK_EQUAL(GetNextWorkRequired(tip, params), (target0 << 1).GetCompact());
    tip.time = t0 + 600 * 1000 - 172'800;
    FLOW_CHECK_EQUAL(GetNextWorkRequired(tip, params), (target0 >> 1).GetCompact());

    // The tip is the schedule's reference: one block's error, either way.
    const arith_uint256 limit = UintToArith256(params.pow_limit);
    for (int64_t error : {int64_t{-600}, int64_t{-1}, int64_t{1}, int64_t{600}}) {
        tip.time = static_cast<uint64_t>(static_cast<int64_t>(t0) + 600 * 1000 + error);
        FLOW_CHECK_EQUAL(GetNextWorkRequired(tip, params),
                         CalculateASERT(target0, error, HALF_LIFE, limit).GetCompact());
    }

    // Before the genesis block, a time the rules never let a chain reach.
    tip.time = t0 - 1;
    FLOW_CHECK_EQUAL(GetNextWorkRequired(tip, params),
                     CalculateASERT(target0, -1 - 600 * 1000, HALF_LIFE, limit).GetCompact());
    tip.time = t0 + 600 * 1000 - 6 * 172'800;
    FLOW_CHECK(tip.time < t0);
    FLOW_CHECK_EQUAL(GetNextWorkRequired(tip, params), (target0 >> 6).GetCompact());
}

FLOW_TEST(pow, next_work_at_the_ends_of_time)
{
    // Times at the ends of the 64-bit range: the target is the limit or 1,
    // with no overflow on the way.
    const consensus::Params params = MainParams();
    const uint32_t limit_bits = UintToArith256(params.pow_limit).GetCompact();
    for (uint64_t genesis_time : {uint64_t{0}, uint64_t{1'797'379'200}, UINT64_MAX / 2, UINT64_MAX}) {
        test::IndexChain chain;
        chain.Append(genesis_time, 0x1c0fffff);
        chain.Append(genesis_time, 0x1c0fffff);
        BlockIndex& tip = chain.Tip();
        tip.time = UINT64_MAX;
        const uint32_t far_behind = GetNextWorkRequired(tip, params);
        tip.time = 0;
        const uint32_t far_ahead = GetNextWorkRequired(tip, params);
        if (genesis_time <= UINT64_MAX / 2) FLOW_CHECK_EQUAL(far_behind, limit_bits);
        if (genesis_time > 600'000'000) FLOW_CHECK_EQUAL(far_ahead, 0x01010000u);
    }

    // On schedule at the largest time: genesis at UINT64_MAX - 600.
    test::IndexChain chain;
    chain.Append(UINT64_MAX - 600, 0x1c0fffff);
    chain.Append(UINT64_MAX, 0x1c0fffff);
    FLOW_CHECK_EQUAL(GetNextWorkRequired(chain.Tip(), params), 0x1c0fffffu);
}

FLOW_TEST(pow, next_work_without_retargeting)
{
    // Regtest: every block keeps its parent's bits, however late.
    const consensus::Params params = ChainParams::RegTest()->GetConsensus();
    test::IndexChain chain;
    chain.Append(0, 0x207fffff);
    chain.Append(10'000'000, 0x1d00ffff);
    FLOW_CHECK_EQUAL(GetNextWorkRequired(chain.Tip(), params), 0x1d00ffffu);
    chain.Append(0, 0x207fffff);
    FLOW_CHECK_EQUAL(GetNextWorkRequired(chain.Tip(), params), 0x207fffffu);
}
