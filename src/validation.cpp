// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <validation.h>

#include <chain.h>
#include <coins.h>
#include <consensus/amount.h>
#include <consensus/block_check.h>
#include <consensus/tx_verify.h>
#include <dbwrapper.h>
#include <node/blockstorage.h>
#include <pow.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <uint256.h>

#include <cassert>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace flow {

Amount GetBlockSubsidy(int height, const consensus::Params& params)
{
    assert(height >= 0 && params.subsidy_halving_interval > 0);
    const int halvings = height / params.subsidy_halving_interval;
    // A shift by 64 or more bits is undefined; the subsidy is 0 from the
    // 33rd halving anyway.
    if (halvings >= 64) return 0;
    return (50 * COIN) >> halvings;
}

bool ContextualCheckBlockHeader(const BlockHeader& header, BlockValidationState& state, const BlockIndex& prev,
                                const consensus::Params& params, uint64_t now)
{
    if (header.bits != GetNextWorkRequired(prev, params)) {
        return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER, "bad-diffbits", "incorrect proof of work");
    }
    if (header.time <= prev.GetMedianTimePast()) {
        return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER, "time-too-old",
                             "block's timestamp is too early");
    }
    if (header.time > now && header.time - now > MAX_FUTURE_BLOCK_TIME) {
        return state.Invalid(BlockValidationResult::BLOCK_TIME_FUTURE, "time-too-new",
                             "block timestamp too far in the future");
    }
    return true;
}

bool ContextualCheckBlock(const Block& block, BlockValidationState& state, const BlockIndex& prev)
{
    const int height = prev.height + 1;
    // Locktimes are judged by the median time past, not by the block's own
    // time, which its miner chooses (BIP 113).
    const uint64_t lock_time_cutoff = prev.GetMedianTimePast();
    for (const TransactionRef& tx : block.transactions) {
        if (!IsFinalTx(*tx, height, lock_time_cutoff)) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-txns-nonfinal",
                                 "non-final transaction " + tx->GetTxid().ToHex());
        }
    }
    // The height in the coinbase's locktime keeps every coinbase's txid
    // unique (Bitcoin needed BIP 34 for this).
    if (block.transactions.empty() || block.transactions[0]->locktime != static_cast<uint64_t>(height)) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cb-height",
                             "coinbase locktime is not the block height");
    }
    return true;
}

bool ConnectBlock(const Block& block, const BlockIndex& index, CoinsViewCache& coins, BlockUndo& undo,
                  const consensus::Params& params, BlockValidationState& state)
{
    const uint256 block_hash = block.header.GetHash();
    if (block_hash != index.GetBlockHash()) {
        throw std::logic_error{"ConnectBlock: the block is not the one its index names"};
    }
    undo.txundo.clear();

    // Check the block again, as Bitcoin Core does: read back from the block
    // files, it is guarded against damage there only by its header's hash and
    // by the merkle root this checks.
    if (!CheckBlock(block, state, params)) return false;

    // The cache stands at the block's parent, at no block for the genesis
    // block.
    const uint256 prev_hash = index.pprev != nullptr ? index.pprev->GetBlockHash() : uint256{};
    if (coins.GetBestBlock() != prev_hash) {
        throw std::logic_error{"ConnectBlock: the coins are not at the block's parent"};
    }
    // The genesis block's coinbase is never spent (section 3.8), so connecting
    // the genesis block only moves the cache's best block, as in Bitcoin Core.
    if (block_hash == params.hash_genesis_block) {
        coins.SetBestBlock(block_hash);
        return true;
    }

    // Apply the block's transactions in order: check each one's inputs, verify
    // its witnesses, count its fee, then spend and create. A transaction
    // spending an output an earlier one created sees it, for the block goes on
    // in order.
    const auto height = static_cast<uint32_t>(index.height);
    Amount fees{0};
    for (const auto& txref : block.transactions) {
        const Transaction& tx = *txref;
        if (tx.IsCoinbase()) {
            TxUndo tx_undo;
            UpdateCoins(coins, tx, tx_undo, height); // spends nothing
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
        UpdateCoins(coins, tx, tx_undo, height);
        undo.txundo.push_back(std::move(tx_undo));
    }
    // The coinbase may claim the subsidy and the fees, and nothing more.
    const Amount subsidy = GetBlockSubsidy(index.height, params);
    const Transaction& coinbase = *block.transactions[0];
    if (coinbase.GetValueOut() > subsidy + fees) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cb-amount",
                             "coinbase claims more than the subsidy and the fees");
    }
    coins.SetBestBlock(block_hash);
    return true;
}

DisconnectResult DisconnectBlock(const Block& block, const BlockIndex& index, const BlockUndo& undo,
                                 CoinsViewCache& coins)
{
    if (block.header.GetHash() != index.GetBlockHash()) {
        throw std::logic_error{"DisconnectBlock: the block is not the one its index names"};
    }
    // The genesis block's coinbase never entered the UTXO set, and there is no
    // parent to go back to.
    if (index.pprev == nullptr) {
        throw std::logic_error{"DisconnectBlock: the genesis block is never disconnected"};
    }
    const auto& transactions = block.transactions;
    if (undo.txundo.size() + 1 != transactions.size()) return DisconnectResult::FAILED;

    const auto height = static_cast<uint32_t>(index.height);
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
            if (moved != Coin{tx.outputs[o], height, tx.IsCoinbase()}) unclean = true; // not the coin expected
        }
        // Put back every coin the transaction spent, but the coinbase's, in the
        // reverse of the order it spent them.
        if (i > 0) {
            const TxUndo& tx_undo = undo.txundo[i - 1];
            if (tx_undo.prevouts.size() != tx.inputs.size()) return DisconnectResult::FAILED;
            for (size_t k = tx_undo.prevouts.size(); k-- > 0;) {
                const OutPoint& outpoint = tx.inputs[k].prevout;
                // A coin already there, in the cache or beneath it, is one
                // whose spend a flush cut short never wrote down. The coin put
                // back replaces it and is not FRESH, as in Bitcoin Core: a
                // FRESH one, spent later, would be forgotten here while the
                // view beneath still held it.
                const bool occupied = coins.HaveCoin(outpoint);
                if (occupied) unclean = true;
                coins.AddCoin(outpoint, Coin{tx_undo.prevouts[k]}, /*possible_overwrite=*/occupied);
            }
        }
    }
    coins.SetBestBlock(index.pprev->GetBlockHash());
    return unclean ? DisconnectResult::UNCLEAN : DisconnectResult::OK;
}

namespace {

/** Apply block to coins whatever part of it they already show, after Bitcoin
 *  Core's RollforwardBlock: spend its inputs where they are still unspent and
 *  add its outputs over whatever is there. */
void RollforwardBlock(const Block& block, const BlockIndex& index, CoinsViewCache& coins)
{
    const auto height = static_cast<uint32_t>(index.height);
    for (const auto& tx : block.transactions) {
        if (!tx->IsCoinbase()) {
            for (const TxIn& input : tx->inputs) coins.SpendCoin(input.prevout);
        }
        AddCoins(coins, *tx, height, /*check_for_overwrite=*/true);
    }
}

} // namespace

void ReplayBlocks(CoinsView& db, const node::BlockManager& blockman)
{
    const std::vector<uint256> heads = db.GetHeadBlocks();
    if (heads.empty()) return; // at a block, or new
    if (heads.size() != 2) throw DBError{"coins database: the head blocks are not two"};
    const BlockIndex* new_tip = blockman.LookupBlockIndex(heads[0]);
    if (new_tip == nullptr) {
        throw DBError{"coins database: the block a flush moved to, " + heads[0].ToHex() +
                      ", is not in the block index"};
    }
    CoinsViewCache cache{&db};
    // Take the blocks of the old branch back off, down to the last block it
    // shares with the new one. UNCLEAN is to be expected: the flush may have
    // written part of a block's coins, or all of them, or none.
    const BlockIndex* fork = nullptr;
    if (!heads[1].IsNull()) {
        const BlockIndex* old_tip = blockman.LookupBlockIndex(heads[1]);
        if (old_tip == nullptr) {
            throw DBError{"coins database: the block a flush moved from, " + heads[1].ToHex() +
                          ", is not in the block index"};
        }
        fork = LastCommonAncestor(*old_tip, *new_tip);
        assert(fork != nullptr); // every block descends from the genesis block
        for (const BlockIndex* index = old_tip; index != fork; index = index->pprev) {
            const Block block = blockman.ReadBlock(*index);
            const BlockUndo undo = blockman.ReadBlockUndo(*index);
            if (DisconnectBlock(block, *index, undo, cache) == DisconnectResult::FAILED) {
                throw node::BlockFileError{"the undo data of the block " + index->GetBlockHash().ToHex() +
                                           " does not fit it"};
            }
        }
    }
    // Roll the blocks of the new branch forward, from the fork or, after a
    // first flush, from the block after the genesis block, whose coinbase is
    // never spent.
    for (int height = fork != nullptr ? fork->height + 1 : 1; height <= new_tip->height; ++height) {
        const BlockIndex& index = *new_tip->GetAncestor(height);
        RollforwardBlock(blockman.ReadBlock(index), index, cache);
    }
    cache.SetBestBlock(new_tip->GetBlockHash());
    cache.Flush();
}

} // namespace flow
