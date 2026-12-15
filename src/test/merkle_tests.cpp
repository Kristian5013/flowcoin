// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Merkle tree tests (consensus/merkle.h): roots from an independent
// cSHAKE256, the shape against RFC 6962's recursive definition, and no two
// lists of leaves with one root. The block roots are in block_tests.cpp.

#include <test/util/framework.h>
#include <test/util/primitives.h>

#include <consensus/merkle.h>
#include <random.h>
#include <uint256.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>
#include <vector>

using namespace flow;
using namespace flow::test;

namespace {

uint256 Node(const uint256& left, const uint256& right)
{
    return CShake("FLC/merkle", Concat({Bytes(left.begin(), left.end()), Bytes(right.begin(), right.end())}));
}

/** RFC 6962, section 2.1: the left subtree holds the largest power of two of leaves below the count. */
uint256 ReferenceRoot(std::span<const uint256> leaves)
{
    if (leaves.size() == 1) return leaves[0];
    size_t left = 1;
    while (left * 2 < leaves.size()) left *= 2;
    return Node(ReferenceRoot(leaves.first(left)), ReferenceRoot(leaves.subspan(left)));
}

std::vector<uint256> RandomLeaves(FastRandomContext& rng, size_t count)
{
    std::vector<uint256> leaves(count);
    for (uint256& leaf : leaves) rng.FillRand(std::span<uint8_t>{leaf.begin(), leaf.end()});
    return leaves;
}

} // namespace

FLOW_TEST(merkle, known_roots)
{
    // Leaves counting up from 0x00, 0x20, ...; roots from an independent
    // cSHAKE256 (Keccak in Python). Five leaves move the odd one up twice.
    const std::vector<uint256> leaves{HashFrom(0x00), HashFrom(0x20), HashFrom(0x40), HashFrom(0x60), HashFrom(0x80)};
    auto root_of = [&](size_t count) { return ComputeMerkleRoot({leaves.begin(), leaves.begin() + count}); };
    FLOW_CHECK(root_of(0) == uint256{});
    FLOW_CHECK(root_of(1) == leaves[0]);
    FLOW_CHECK_EQUAL(root_of(2).ToHex(), "45696785359ccbc933b31ca8fd6d5b824711fe1f59fce97bcb68945b094b6d00");
    FLOW_CHECK_EQUAL(root_of(3).ToHex(), "b4289ad9415e7e1e635faa73a0220f8da3cec01dcbcbf4d82cabdb98ac9c69e2");
    FLOW_CHECK_EQUAL(root_of(5).ToHex(), "1351b8c587c2f62794f80eb70bf3e5926abcd20b63876dc2673436527d7770fe");
    FLOW_CHECK(root_of(2) == Node(leaves[0], leaves[1]));
}

FLOW_TEST(merkle, rfc6962_shape)
{
    // Level by level, with the odd node moving up, gives the tree of RFC
    // 6962's recursive definition, for every count up to 300.
    FastRandomContext rng{std::array<uint8_t, 32>{7}};
    bool ok = true;
    for (size_t count = 1; count <= 300; ++count) {
        const std::vector<uint256> leaves = RandomLeaves(rng, count);
        ok = ok && ComputeMerkleRoot(leaves) == ReferenceRoot(leaves);
    }
    FLOW_CHECK(ok);
}

FLOW_TEST(merkle, every_change_changes_the_root)
{
    // Changing a leaf, swapping two, dropping the last or repeating it all
    // change the root. In Bitcoin's tree, repeating the last leaves of an odd
    // level keeps the root (CVE-2012-2459); here no list of leaves shares it.
    FastRandomContext rng{std::array<uint8_t, 32>{8}};
    bool ok = true;
    for (size_t count = 1; count <= 40; ++count) {
        const std::vector<uint256> leaves = RandomLeaves(rng, count);
        const uint256 root = ComputeMerkleRoot(leaves);
        for (size_t i = 0; i < count; ++i) {
            std::vector<uint256> changed = leaves;
            changed[i].data()[rng.RandRange(uint256::SIZE)] ^= static_cast<uint8_t>(1 + rng.RandRange(255));
            ok = ok && ComputeMerkleRoot(changed) != root;
            if (i + 1 < count) {
                std::vector<uint256> swapped = leaves;
                std::swap(swapped[i], swapped[i + 1]);
                ok = ok && ComputeMerkleRoot(swapped) != root;
            }
        }
        std::vector<uint256> repeated = leaves;
        repeated.push_back(leaves.back());
        ok = ok && ComputeMerkleRoot(repeated) != root;
        // Bitcoin's mutation: repeat the last leaves so that the levels pair them with themselves.
        for (size_t tail = 1; tail <= count; tail *= 2) {
            std::vector<uint256> doubled = leaves;
            doubled.insert(doubled.end(), leaves.end() - static_cast<std::ptrdiff_t>(tail), leaves.end());
            ok = ok && ComputeMerkleRoot(doubled) != root;
        }
        if (count > 1) ok = ok && ComputeMerkleRoot({leaves.begin(), leaves.end() - 1}) != root;
    }
    FLOW_CHECK(ok);
}
