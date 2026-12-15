// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Block index tests (chain.h): the skip list, after Bitcoin Core's
// skiplist_tests.cpp, the median time past at its bounds, and the work of
// a block, against values computed with Python's integers.

#include <test/util/framework.h>
#include <test/util/chain.h>
#include <test/util/random.h>

#include <arith_uint256.h>
#include <chain.h>
#include <primitives/block.h>
#include <uint256.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

using namespace flow;
using namespace flow::test;

namespace {

/** A chain of blocks with these times, at difficulty 1. */
IndexChain ChainWithTimes(const std::vector<uint64_t>& times)
{
    IndexChain chain;
    for (uint64_t time : times) chain.Append(time, 0x1d00ffff);
    return chain;
}

} // namespace

FLOW_TEST(chain, skip_list)
{
    constexpr int LENGTH{100'000};
    IndexChain chain;
    for (int i = 0; i < LENGTH; ++i) chain.Append(0, 0x1d00ffff);

    for (int i = 0; i < LENGTH; ++i) {
        const BlockIndex& block = chain[static_cast<size_t>(i)];
        if (i == 0) {
            FLOW_CHECK(block.pskip == nullptr);
        } else {
            // A skip pointer leads to an earlier block of the same chain.
            FLOW_CHECK(block.pskip != nullptr && block.pskip->height < i &&
                       block.pskip == &chain[static_cast<size_t>(block.pskip->height)]);
        }
    }

    TestRng rng{"chain skip list"};
    BlockIndex& tip = chain.Tip();
    for (int i = 0; i < 1000; ++i) {
        const int from = static_cast<int>(rng.Below(LENGTH - 1));
        const int to = static_cast<int>(rng.Below(static_cast<size_t>(from) + 1));
        FLOW_CHECK(tip.GetAncestor(from) == &chain[static_cast<size_t>(from)]);
        FLOW_CHECK(chain[static_cast<size_t>(from)].GetAncestor(to) == &chain[static_cast<size_t>(to)]);
        FLOW_CHECK(chain[static_cast<size_t>(from)].GetAncestor(0) == &chain[0]);
    }

    // Every ancestor of one block, and the heights it has none at.
    BlockIndex& block = chain[1234];
    for (int height = 0; height <= 1234; ++height) {
        FLOW_CHECK(block.GetAncestor(height) == &chain[static_cast<size_t>(height)]);
    }
    FLOW_CHECK(block.GetAncestor(1235) == nullptr);
    FLOW_CHECK(block.GetAncestor(-1) == nullptr);
    FLOW_CHECK(chain[0].GetAncestor(0) == &chain[0]);
    FLOW_CHECK(chain[0].GetAncestor(1) == nullptr);
}

FLOW_TEST(chain, skip_heights)
{
    // Bitcoin Core's skip pointers, which reach any of 2^18 ancestors in
    // at most 110 steps; any lower heights would give the same answers,
    // only more slowly. Computed with Python from Core's GetSkipHeight.
    IndexChain chain;
    for (int i = 0; i <= 100'000; ++i) chain.Append(0, 0x1d00ffff);
    const std::vector<int> first{0, 0, 1, 0, 1, 4, 1, 0, 1, 8, 1, 8, 1, 12, 9, 0,
                                 1, 16, 1, 16, 1, 20, 17, 16, 1, 24, 17, 24, 17, 28, 25, 0};
    for (size_t i = 0; i < first.size(); ++i) FLOW_CHECK_EQUAL(chain[i + 1].pskip->height, first[i]);
    FLOW_CHECK_EQUAL(chain[1000].pskip->height, 992);
    FLOW_CHECK_EQUAL(chain[1001].pskip->height, 961);
    FLOW_CHECK_EQUAL(chain[4095].pskip->height, 4089);
    FLOW_CHECK_EQUAL(chain[65537].pskip->height, 1);
    FLOW_CHECK_EQUAL(chain[99999].pskip->height, 99993);
}

FLOW_TEST(chain, ancestor_without_skip_pointers)
{
    // GetAncestor falls back to the parents where no skip pointer is set.
    IndexChain chain;
    for (int i = 0; i < 100; ++i) chain.Append(0, 0x1d00ffff);
    for (size_t i = 0; i < chain.size(); ++i) chain[i].pskip = nullptr;
    for (int height = 0; height < 100; ++height) {
        FLOW_CHECK(chain.Tip().GetAncestor(height) == &chain[static_cast<size_t>(height)]);
    }
}

FLOW_TEST(chain, median_time_past)
{
    // One block: its own time. Two: the later one, the upper median.
    FLOW_CHECK_EQUAL(ChainWithTimes({500}).Tip().GetMedianTimePast(), 500u);
    FLOW_CHECK_EQUAL(ChainWithTimes({500, 400}).Tip().GetMedianTimePast(), 500u);
    FLOW_CHECK_EQUAL(ChainWithTimes({500, 400, 450}).Tip().GetMedianTimePast(), 450u);
    FLOW_CHECK_EQUAL(ChainWithTimes({10, 40, 30, 20}).Tip().GetMedianTimePast(), 30u);

    // Eleven blocks out of order: the sixth smallest time.
    const std::vector<uint64_t> eleven{90, 10, 100, 30, 60, 50, 110, 20, 80, 40, 70};
    FLOW_CHECK_EQUAL(ChainWithTimes(eleven).Tip().GetMedianTimePast(), 60u);

    // A twelfth block: the first one no longer counts. Medians of the last
    // 10 or of all 12 blocks would be 70 and 70, then 60 and 60.
    std::vector<uint64_t> twelve = eleven;
    twelve.push_back(1000);
    FLOW_CHECK_EQUAL(ChainWithTimes(twelve).Tip().GetMedianTimePast(), 60u);
    twelve.back() = 5;
    FLOW_CHECK_EQUAL(ChainWithTimes(twelve).Tip().GetMedianTimePast(), 50u);

    // Each block's own median covers its ancestors only.
    IndexChain chain = ChainWithTimes(eleven);
    FLOW_CHECK_EQUAL(chain[0].GetMedianTimePast(), 90u);
    FLOW_CHECK_EQUAL(chain[4].GetMedianTimePast(), 60u);

    // The full range of 64-bit times.
    FLOW_CHECK_EQUAL(ChainWithTimes({UINT64_MAX, 0, UINT64_MAX}).Tip().GetMedianTimePast(), UINT64_MAX);
}

FLOW_TEST(chain, block_proof)
{
    // 2^256 / (target + 1), rounded down, computed with Python's integers.
    BlockIndex block;
    block.bits = 0x1d00ffff;
    FLOW_CHECK(GetBlockProof(block) == arith_uint256{0x1'0001'0001}); // Bitcoin's genesis block
    block.bits = 0x1c0fffff;
    FLOW_CHECK(GetBlockProof(block) == arith_uint256{0x10'0001'0000});
    block.bits = 0x1b0404cb;
    FLOW_CHECK(GetBlockProof(block) == arith_uint256{0x3fb3'ab76'4c00});
    block.bits = 0x207fffff; // regtest: every second hash
    FLOW_CHECK(GetBlockProof(block) == arith_uint256{2});
    block.bits = 0x01010000; // the target 1, which 2 of the 2^256 hashes meet
    FLOW_CHECK(GetBlockProof(block) == arith_uint256{1} << 255);

    // Bits that encode no valid target are worth nothing, 0x21010001 too,
    // although 2^256 + 2^240 wraps around to the value 2^240.
    for (uint32_t bits :
         {0x00000000u, 0x01000000u, 0x01810000u, 0x04923456u, 0x21010000u, 0x21010001u, 0xff123456u}) {
        block.bits = bits;
        FLOW_CHECK(GetBlockProof(block) == arith_uint256{0});
    }
}

FLOW_TEST(chain, chain_work)
{
    // The work of a chain is the sum of its blocks' work, whatever the order.
    IndexChain chain;
    chain.Append(0, 0x1d00ffff);
    chain.Append(0, 0x1c0fffff);
    chain.Append(0, 0x207fffff);
    FLOW_CHECK(chain[0].chain_work == arith_uint256{0x1'0001'0001});
    FLOW_CHECK(chain[1].chain_work == arith_uint256{0x1'0001'0001 + 0x10'0001'0000});
    FLOW_CHECK(chain.Tip().chain_work == arith_uint256{0x1'0001'0001 + 0x10'0001'0000 + 2});

    // A target 0xffff00 / 0x0fffff times smaller, just under 16, is worth
    // more than 15 blocks at difficulty 1 and less than 16.
    const arith_uint256 harder = chain[1].chain_work - chain[0].chain_work;
    IndexChain longer;
    for (int i = 0; i < 15; ++i) longer.Append(0, 0x1d00ffff);
    FLOW_CHECK(longer.Tip().chain_work < harder);
    longer.Append(0, 0x1d00ffff);
    FLOW_CHECK(longer.Tip().chain_work > harder);
}

FLOW_TEST(chain, index_from_header)
{
    BlockHeader header;
    header.version = 7;
    header.prev_hash = uint256::FromHex(std::string(64, 'a')).value();
    header.merkle_root = uint256::FromHex(std::string(64, 'b')).value();
    header.time = 0x0102030405060708;
    header.bits = 0x1d00ffff;
    header.nonce = 0x1112131415161718;
    const BlockIndex index{header};
    FLOW_CHECK_EQUAL(index.version, 7u);
    FLOW_CHECK(index.merkle_root == header.merkle_root);
    FLOW_CHECK_EQUAL(index.time, header.time);
    FLOW_CHECK_EQUAL(index.bits, header.bits);
    FLOW_CHECK_EQUAL(index.nonce, header.nonce);
    FLOW_CHECK(index.pprev == nullptr && index.pskip == nullptr && index.height == 0);
}
