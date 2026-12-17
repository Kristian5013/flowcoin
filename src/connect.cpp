// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <connect.h>

#include <chain.h>
#include <coins.h>
#include <consensus/amount.h>
#include <consensus/tx_verify.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <validation.h>

#include <stdexcept>
#include <utility>
#include <vector>

namespace flow {

bool ConnectBlock(const Block& block, const BlockIndex& index, CoinsViewCache& coins, BlockUndo& undo,
                  const consensus::Params& params, BlockValidationState& state)
{
    // The genesis block's coinbase is never spent (section 3.9), so connecting
    // the genesis block only moves the cache's best block, as Bitcoin Core's.
    if (index.pprev == nullptr) {
        coins.SetBestBlock(index.GetBlockHash());
        return true;
    }
    // The cache stands at the parent of this block.
    if (coins.GetBestBlock() != index.pprev->GetBlockHash()) {
        throw std::logic_error{"ConnectBlock: the coins are not at the block's parent"};
    }
    undo.txundo.clear();

    // Apply the block's transactions in order: check each one's inputs, verify
    // its witness, count its fee, then spend and create. A transaction spending
    // an output an earlier one created sees it, for the block goes on in order.
    Amount fees{0};
    for (const auto& txref : block.transactions) {
        const Transaction& tx = *txref;
        if (tx.IsCoinbase()) {
            TxUndo tx_undo;
            UpdateCoins(coins, tx, tx_undo, static_cast<uint32_t>(index.height)); // spends nothing
            continue;
        }
        TxValidationState tx_state;
        Amount fee{0};
        if (!CheckTxInputs(tx, tx_state, coins, index.height, fee)) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, tx_state.GetRejectReason(),
                                 tx_state.GetDebugMessage());
        }
        std::vector<TxOut> spent_outputs;
        spent_outputs.reserve(tx.inputs.size());
        for (const TxIn& input : tx.inputs) {
            spent_outputs.push_back(coins.AccessCoin(input.prevout).out);
        }
        if (!CheckInputWitnesses(tx, spent_outputs, tx_state)) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, tx_state.GetRejectReason(),
                                 tx_state.GetDebugMessage());
        }
        fees += fee;
        if (!MoneyRange(fees)) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-txns-accumulated-fee-outofrange",
                                 "the block's fees are out of MoneyRange");
        }
        TxUndo tx_undo;
        UpdateCoins(coins, tx, tx_undo, static_cast<uint32_t>(index.height));
        undo.txundo.push_back(std::move(tx_undo));
    }
    // The coinbase may claim the subsidy and the fees, and nothing more.
    const Amount subsidy = GetBlockSubsidy(index.height, params);
    const Transaction& coinbase = *block.transactions[0];
    if (coinbase.GetValueOut() > subsidy + fees) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cb-amount",
                             "coinbase claims more than the subsidy and the fees");
    }
    coins.SetBestBlock(index.GetBlockHash());
    return true;
}

DisconnectResult DisconnectBlock(const Block& block, const BlockIndex& index, const BlockUndo& undo,
                                 CoinsViewCache& coins)
{
    const auto& transactions = block.transactions;
    if (undo.txundo.size() + 1 != transactions.size()) return DisconnectResult::FAILED;

    bool unclean = false;
    for (size_t i = transactions.size(); i-- > 0;) {
        const Transaction& tx = *transactions[i];
        // Take back every coin the transaction created.
        for (uint32_t o = 0; o < tx.outputs.size(); ++o) {
            Coin moved;
            if (!coins.SpendCoin(OutPoint{tx.GetTxid(), o}, &moved)) {
                unclean = true; // the coin is not there
                continue;
            }
            const Coin expected{tx.outputs[o], static_cast<uint32_t>(index.height), tx.IsCoinbase()};
            if (!(moved == expected)) unclean = true; // not the coin expected
        }
        // Put back every coin the transaction spent, in the reverse of the
        // order it spent them, but the coinbase's.
        if (i > 0) {
            const TxUndo& tx_undo = undo.txundo[i - 1];
            if (tx_undo.prevouts.size() != tx.inputs.size()) return DisconnectResult::FAILED;
            for (size_t k = tx_undo.prevouts.size(); k-- > 0;) {
                const OutPoint& outpoint = tx.inputs[k].prevout;
                if (coins.HaveCoinInCache(outpoint)) unclean = true; // already there
                coins.AddCoin(outpoint, Coin{tx_undo.prevouts[k]}, /*possible_overwrite=*/true);
            }
        }
    }
    coins.SetBestBlock(index.pprev != nullptr ? index.pprev->GetBlockHash() : uint256{});
    return unclean ? DisconnectResult::UNCLEAN : DisconnectResult::OK;
}

} // namespace flow
