// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <consensus/block_check.h>

#include <consensus/consensus.h>
#include <consensus/merkle.h>
#include <consensus/tx_check.h>
#include <pow.h>
#include <primitives/block.h>
#include <serialize.h>

#include <cstddef>
#include <string>

namespace flow {

bool CheckBlockHeader(const BlockHeader& header, BlockValidationState& state, const consensus::Params& params,
                      bool check_pow)
{
    if (check_pow && !CheckProofOfWork(header.GetHash(), header.bits, params)) {
        return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER, "high-hash", "proof of work failed");
    }
    return true;
}

bool CheckBlock(const Block& block, BlockValidationState& state, const consensus::Params& params, bool check_pow,
                bool check_merkle_root)
{
    if (!CheckBlockHeader(block.header, state, params, check_pow)) return false;

    // Until the transactions are known to be the ones the header commits to,
    // a failure would say nothing about the block the hash names.
    if (check_merkle_root && BlockMerkleRoot(block) != block.header.merkle_root) {
        return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "bad-txnmrklroot", "merkle_root mismatch");
    }

    if (block.transactions.empty() || GetSerializeSize(block) > MAX_BLOCK_SIZE) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-blk-length", "size limits failed");
    }
    if (!block.transactions[0]->IsCoinbase()) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cb-missing", "first tx is not coinbase");
    }
    for (size_t i = 1; i < block.transactions.size(); ++i) {
        if (block.transactions[i]->IsCoinbase()) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cb-multiple", "more than one coinbase");
        }
    }
    for (const TransactionRef& tx : block.transactions) {
        TxValidationState tx_state;
        if (!CheckTransaction(*tx, tx_state)) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, tx_state.GetRejectReason(),
                                 "tx " + tx->GetTxid().ToHex() + " failed: " + tx_state.ToString());
        }
    }
    return true;
}

} // namespace flow
