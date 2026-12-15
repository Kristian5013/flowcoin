// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <consensus/merkle.h>

#include <crypto/sha3.h>
#include <hash.h>
#include <primitives/block.h>

#include <cstddef>
#include <utility>

namespace flow {

uint256 ComputeMerkleRoot(std::vector<uint256> leaves)
{
    static const crypto::CSHAKE256 hasher{"FLC/merkle"};
    if (leaves.empty()) return uint256{};
    // Each level overwrites the front of the one below it.
    std::vector<uint256>& level = leaves;
    while (level.size() > 1) {
        size_t parents = 0;
        for (size_t i = 0; i + 1 < level.size(); i += 2) {
            level[parents++] = (HashWriter{hasher} << level[i] << level[i + 1]).GetHash();
        }
        if (level.size() % 2 == 1) level[parents++] = level.back();
        level.resize(parents);
    }
    return level[0];
}

uint256 BlockTxidRoot(const Block& block)
{
    std::vector<uint256> leaves;
    leaves.reserve(block.transactions.size());
    for (const TransactionRef& tx : block.transactions) leaves.push_back(tx->GetTxid().ToUint256());
    return ComputeMerkleRoot(std::move(leaves));
}

uint256 BlockWtxidRoot(const Block& block)
{
    std::vector<uint256> leaves;
    leaves.reserve(block.transactions.size());
    for (const TransactionRef& tx : block.transactions) leaves.push_back(tx->GetWtxid().ToUint256());
    return ComputeMerkleRoot(std::move(leaves));
}

uint256 BlockMerkleRoot(const Block& block)
{
    static const crypto::CSHAKE256 hasher{"FLC/merkle/root"};
    return (HashWriter{hasher} << BlockTxidRoot(block) << BlockWtxidRoot(block)).GetHash();
}

} // namespace flow
