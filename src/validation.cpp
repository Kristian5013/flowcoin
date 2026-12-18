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
#include <kernel/cs_main.h>
#include <node/blockstorage.h>
#include <pow.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <random.h>
#include <sync.h>
#include <txdb.h>
#include <uint256.h>
#include <undo.h>
#include <util/fs_helpers.h>
#include <util/time.h>

#include <algorithm>
#include <cassert>
#include <chrono>
#include <cstddef>
#include <deque>
#include <map>
#include <memory>
#include <ranges>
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
    LOCK(cs_main);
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

// Chainstate

Chainstate::Chainstate(node::BlockManager& blockman, ChainstateManager& chainman)
    : m_blockman{blockman}, m_chainman{chainman}
{
}

void Chainstate::TryAddBlockIndexCandidate(BlockIndex* block)
{
    AssertLockHeld(cs_main);
    // Only a block with as much work as the tip or more may become the tip.
    if (m_chain.Tip() != nullptr && m_candidates.value_comp()(block, m_chain.Tip())) return;
    m_candidates.insert(block);
}

void Chainstate::PruneBlockIndexCandidates()
{
    AssertLockHeld(cs_main);
    auto it = m_candidates.begin();
    while (it != m_candidates.end() && m_candidates.value_comp()(*it, m_chain.Tip())) it = m_candidates.erase(it);
    // The tip is left, or a better block the tip is on its way to.
    assert(!m_candidates.empty());
}

void Chainstate::SetBlockFailureFlags(BlockIndex* invalid_block)
{
    AssertLockHeld(cs_main);
    for (BlockIndex* block : m_blockman.GetAllBlockIndices()) {
        if (block != invalid_block && block->GetAncestor(invalid_block->height) == invalid_block) {
            block->status |= BLOCK_FAILED_VALID;
            m_blockman.SetDirty(*block);
        }
    }
}

void Chainstate::InvalidBlockFound(BlockIndex* block, const BlockValidationState& state)
{
    AssertLockHeld(cs_main);
    // A mutated block says nothing about the block its hash names, which may
    // yet come and be valid.
    if (state.GetResult() == BlockValidationResult::BLOCK_MUTATED) return;
    block->status |= BLOCK_FAILED_VALID;
    m_blockman.SetDirty(*block);
    m_candidates.erase(block);
    InvalidChainFound(block);
}

void Chainstate::InvalidChainFound(BlockIndex* block)
{
    AssertLockHeld(cs_main);
    BlockIndex*& best_invalid = m_chainman.m_best_invalid;
    if (best_invalid == nullptr || block->chain_work > best_invalid->chain_work) best_invalid = block;
    SetBlockFailureFlags(block);
    const BlockIndex* best_header = m_chainman.m_best_header;
    if (best_header != nullptr && best_header->GetAncestor(block->height) == block) m_chainman.RecalculateBestHeader();
}

void Chainstate::InitCoinsDB(size_t cache_bytes, CoinsViewDB::Options options)
{
    // CoinsViewDB masks the values whatever the options say.
    auto db = std::make_unique<CoinsViewDB>((m_chainman.m_options.datadir / "chainstate").string(),
                                            DBWrapper::Options::ForCache(cache_bytes), std::move(options));
    LOCK(cs_main);
    m_coins_db = std::move(db);
}

void Chainstate::InitCoinsCache(size_t cache_size_bytes)
{
    AssertLockHeld(cs_main);
    assert(m_coins_db != nullptr);
    m_coins_tip_cache_size_bytes = cache_size_bytes;
    m_coins_tip = std::make_unique<CoinsViewCache>(m_coins_db.get());
}

CoinsViewCache& Chainstate::CoinsTip()
{
    AssertLockHeld(cs_main);
    assert(m_coins_tip != nullptr);
    return *m_coins_tip;
}

CoinsViewDB& Chainstate::CoinsDB()
{
    AssertLockHeld(cs_main);
    assert(m_coins_db != nullptr);
    return *m_coins_db;
}

CoinsCacheSizeState Chainstate::GetCoinsCacheSizeState()
{
    AssertLockHeld(cs_main);
    return GetCoinsCacheSizeState(m_coins_tip_cache_size_bytes);
}

CoinsCacheSizeState Chainstate::GetCoinsCacheSizeState(size_t max_coins_cache_size_bytes)
{
    AssertLockHeld(cs_main);
    const auto cache_size = static_cast<int64_t>(CoinsTip().DynamicMemoryUsage());
    const auto total_space = static_cast<int64_t>(max_coins_cache_size_bytes);
    if (cache_size > total_space) return CoinsCacheSizeState::CRITICAL;
    if (cache_size > LargeCoinsCacheThreshold(total_space)) return CoinsCacheSizeState::LARGE;
    return CoinsCacheSizeState::OK;
}

void Chainstate::FlushStateToDisk(FlushStateMode mode)
{
    LOCK(cs_main);
    const CoinsCacheSizeState cache_state = GetCoinsCacheSizeState();
    // Near its limit, the cache is emptied while there is time, between
    // blocks; over it, at once.
    const bool cache_large = mode == FlushStateMode::PERIODIC && cache_state >= CoinsCacheSizeState::LARGE;
    const bool cache_critical = mode == FlushStateMode::IF_NEEDED && cache_state >= CoinsCacheSizeState::CRITICAL;
    // Written often enough that a crash costs little to catch up on.
    const bool periodic_write = mode == FlushStateMode::PERIODIC && NodeClock::now() >= m_next_write;
    const bool empty_cache = mode == FlushStateMode::FORCE_FLUSH || cache_large || cache_critical;
    const bool should_write = mode == FlushStateMode::FORCE_SYNC || empty_cache || periodic_write;
    if (should_write) {
        if (!CheckDiskSpace(m_blockman.BlocksDir())) throw DBError{"the disk is too full to write the block index"};
        if (!m_blockman.FlushChainstateBlockFile()) throw node::BlockFileError{"the block files cannot be flushed"};
        m_blockman.WriteBlockIndexDB();
        if (!CoinsTip().GetBestBlock().IsNull()) {
            // As Bitcoin Core reckons: about 48 bytes a coin, written to the
            // log and again to the tables, and a margin of two.
            if (!CheckDiskSpace(m_chainman.m_options.datadir, uint64_t{48} * 2 * 2 * CoinsTip().GetCacheSize())) {
                throw DBError{"the disk is too full to write the UTXO set"};
            }
            if (empty_cache) {
                CoinsTip().Flush();
            } else {
                CoinsTip().Sync();
            }
        }
    }
    if (should_write || m_next_write == NodeClock::time_point::max()) {
        const auto range = std::chrono::duration_cast<std::chrono::microseconds>(DATABASE_WRITE_INTERVAL_MAX -
                                                                                 DATABASE_WRITE_INTERVAL_MIN);
        m_next_write = NodeClock::now() + DATABASE_WRITE_INTERVAL_MIN +
                       std::chrono::microseconds{FastRandomContext{}.RandRange(range.count())};
    }
}

void Chainstate::ForceFlushStateToDisk(bool wipe_cache)
{
    FlushStateToDisk(wipe_cache ? FlushStateMode::FORCE_FLUSH : FlushStateMode::FORCE_SYNC);
}

bool Chainstate::LoadChainTip()
{
    AssertLockHeld(cs_main);
    const uint256 best_block = CoinsTip().GetBestBlock();
    assert(!best_block.IsNull());
    if (m_chain.Tip() != nullptr && m_chain.Tip()->GetBlockHash() == best_block) return true;
    BlockIndex* const tip = m_blockman.LookupBlockIndex(best_block);
    if (tip == nullptr) return false;
    m_chain.SetTip(*tip);
    // The candidates are ordered by sequence id, among other things, so none
    // may be in the set while it changes.
    assert(m_candidates.empty());
    for (BlockIndex* block = tip; block != nullptr; block = block->pprev) {
        block->sequence_id = SEQ_ID_BEST_CHAIN_FROM_DISK;
    }
    return true;
}

void Chainstate::PopulateBlockIndexCandidates()
{
    AssertLockHeld(cs_main);
    for (BlockIndex* block : m_blockman.GetAllBlockIndices()) {
        if (block->IsValid(BLOCK_VALID_TRANSACTIONS) && block->HaveNumChainTxs()) TryAddBlockIndexCandidate(block);
    }
}

VerifyDBResult VerifyDB(Chainstate& chainstate, const consensus::Params& params, CoinsView& coinsview, int check_level,
                        int check_depth)
{
    AssertLockHeld(cs_main);
    const Chain& chain = chainstate.m_chain;
    if (chain.Tip() == nullptr || chain.Tip()->pprev == nullptr) return VerifyDBResult::SUCCESS;
    if (check_depth <= 0 || check_depth > chain.Height()) check_depth = chain.Height();
    const node::BlockManager& blockman = chainstate.m_blockman;
    CoinsViewCache coins{&coinsview};
    const BlockIndex* index = chain.Tip();
    bool unclean = false;
    bool skipped_l3_checks = false;
    try {
        for (; index->pprev != nullptr && index->height > chain.Height() - check_depth; index = index->pprev) {
            // Level 0: the block reads back, as the block its index names.
            const Block block = blockman.ReadBlock(*index);
            // Level 1: its transactions are whole, as its merkle root says.
            BlockValidationState state;
            if (check_level >= 1 && !CheckBlock(block, state, params)) return VerifyDBResult::CORRUPTED_BLOCK_DB;
            // Level 2: its undo data reads back and matches its checksum.
            BlockUndo undo;
            if (check_level >= 2) undo = blockman.ReadBlockUndo(*index);
            // Level 3: it comes off the UTXO set cleanly, while there is
            // memory for the coins taken off.
            if (check_level >= 3) {
                if (coins.DynamicMemoryUsage() + chainstate.CoinsTip().DynamicMemoryUsage() <=
                    chainstate.m_coins_tip_cache_size_bytes) {
                    assert(coins.GetBestBlock() == index->GetBlockHash());
                    switch (DisconnectBlock(block, *index, undo, coins)) {
                    case DisconnectResult::OK:
                        break;
                    case DisconnectResult::UNCLEAN:
                        // The blocks below are checked too, as in Bitcoin Core.
                        unclean = true;
                        break;
                    case DisconnectResult::FAILED:
                        return VerifyDBResult::CORRUPTED_BLOCK_DB;
                    }
                } else {
                    skipped_l3_checks = true;
                }
            }
        }
        if (unclean) return VerifyDBResult::CORRUPTED_BLOCK_DB;
        // Level 4: the blocks taken off connect again, up to the tip.
        if (check_level >= 4 && !skipped_l3_checks) {
            while (index != chain.Tip()) {
                index = chain.Next(*index);
                const Block block = blockman.ReadBlock(*index);
                BlockUndo undo;
                BlockValidationState state;
                if (!ConnectBlock(block, *index, coins, undo, params, state)) {
                    return VerifyDBResult::CORRUPTED_BLOCK_DB;
                }
            }
        }
    } catch (const node::BlockFileError&) {
        // A block or undo data that cannot be read or does not check out.
        return VerifyDBResult::CORRUPTED_BLOCK_DB;
    }
    return skipped_l3_checks ? VerifyDBResult::SKIPPED_L3_CHECKS : VerifyDBResult::SUCCESS;
}

bool Chainstate::ConnectTip(BlockValidationState& state, BlockIndex* index, std::shared_ptr<const Block> block)
{
    AssertLockHeld(cs_main);
    assert(index->pprev == m_chain.Tip());
    if (block == nullptr) block = std::make_shared<const Block>(m_blockman.ReadBlock(*index));
    {
        CoinsViewCache view{&CoinsTip()};
        BlockUndo undo;
        if (!ConnectBlock(*block, *index, view, undo, m_chainman.GetConsensus(), state)) {
            if (state.GetResult() == BlockValidationResult::BLOCK_MUTATED) {
                throw node::BlockFileError{"the block " + index->GetBlockHash().ToHex() + " on disk is damaged: " +
                                           state.GetRejectReason()};
            }
            InvalidBlockFound(index, state);
            return false;
        }
        // The genesis block's coinbase is never spent: it has no undo data,
        // and stays at BLOCK_VALID_TRANSACTIONS, as in Bitcoin Core.
        if (index->pprev != nullptr) {
            m_blockman.WriteBlockUndo(undo, *index);
            if (index->RaiseValidity(BLOCK_VALID_SCRIPTS)) m_blockman.SetDirty(*index);
        }
        view.Flush();
    }
    FlushStateToDisk(FlushStateMode::IF_NEEDED);
    m_chain.SetTip(*index);
    return true;
}

void Chainstate::DisconnectTip()
{
    AssertLockHeld(cs_main);
    BlockIndex* const tip = m_chain.Tip();
    assert(tip != nullptr && tip->pprev != nullptr);
    const Block block = m_blockman.ReadBlock(*tip);
    const BlockUndo undo = m_blockman.ReadBlockUndo(*tip);
    {
        CoinsViewCache view{&CoinsTip()};
        assert(view.GetBestBlock() == tip->GetBlockHash());
        switch (DisconnectBlock(block, *tip, undo, view)) {
        case DisconnectResult::OK:
            break;
        case DisconnectResult::UNCLEAN:
            throw DBError{"the UTXO set does not hold what the undo data of block " + tip->GetBlockHash().ToHex() +
                          " says"};
        case DisconnectResult::FAILED:
            throw node::BlockFileError{"the undo data of block " + tip->GetBlockHash().ToHex() +
                                       " does not fit the block"};
        }
        view.Flush();
    }
    FlushStateToDisk(FlushStateMode::IF_NEEDED);
    m_chain.SetTip(*tip->pprev);
}

BlockIndex* Chainstate::FindMostWorkChain()
{
    AssertLockHeld(cs_main);
    while (!m_candidates.empty()) {
        BlockIndex* const most_work = *m_candidates.rbegin();
        // The chain's blocks passed; none of those between it and the
        // candidate may have failed.
        BlockIndex* failed = nullptr;
        for (BlockIndex* block = most_work; block != nullptr && !m_chain.Contains(*block); block = block->pprev) {
            assert(block->HaveNumChainTxs());
            if ((block->status & BLOCK_FAILED_VALID) != 0) {
                failed = block;
                break;
            }
        }
        if (failed == nullptr) return most_work;
        BlockIndex*& best_invalid = m_chainman.m_best_invalid;
        if (best_invalid == nullptr || most_work->chain_work > best_invalid->chain_work) best_invalid = most_work;
        for (BlockIndex* block = most_work; block != failed; block = block->pprev) m_candidates.erase(block);
        m_candidates.erase(failed);
    }
    return nullptr;
}

void Chainstate::ActivateBestChainStep(BlockIndex& most_work, const std::shared_ptr<const Block>& block,
                                       bool& invalid_found)
{
    AssertLockHeld(cs_main);
    const BlockIndex* const old_tip = m_chain.Tip();
    const BlockIndex* const fork = m_chain.FindFork(&most_work);
    while (m_chain.Tip() != nullptr && m_chain.Tip() != fork) DisconnectTip();

    // The blocks up to most_work, 32 at a time, as Bitcoin Core connects
    // them, so as not to look up the whole way when a few blocks will do.
    int height = fork != nullptr ? fork->height : -1;
    std::vector<BlockIndex*> to_connect;
    while (height != most_work.height) {
        const int target_height = std::min(height + 32, most_work.height);
        to_connect.clear();
        for (BlockIndex* next = most_work.GetAncestor(target_height); next != nullptr && next->height != height;
             next = next->pprev) {
            to_connect.push_back(next);
        }
        height = target_height;
        for (BlockIndex* next : to_connect | std::views::reverse) {
            BlockValidationState state;
            if (!ConnectTip(state, next, next == &most_work ? block : nullptr)) {
                InvalidChainFound(to_connect.front());
                invalid_found = true;
                return;
            }
            PruneBlockIndexCandidates();
            // Better off than before: ActivateBestChain may let go of
            // cs_main for a moment.
            if (old_tip == nullptr || m_chain.Tip()->chain_work > old_tip->chain_work) return;
        }
    }
}

void Chainstate::ActivateBestChain(std::shared_ptr<const Block> block)
{
    AssertLockNotHeld(m_chainstate_mutex);
    AssertLockNotHeld(cs_main);
    LOCK(m_chainstate_mutex);
    BlockIndex* most_work = nullptr;
    BlockIndex* new_tip = nullptr;
    do {
        LOCK(cs_main);
        const BlockIndex* const starting_tip = m_chain.Tip();
        bool blocks_connected = false;
        // cs_main is not let go of until the tip is at least as good as it
        // was: a reorganization takes blocks off first.
        do {
            if (most_work == nullptr) most_work = FindMostWorkChain();
            if (most_work == nullptr || most_work == m_chain.Tip()) break;
            bool invalid_found = false;
            const bool is_block = block != nullptr && block->header.GetHash() == most_work->GetBlockHash();
            ActivateBestChainStep(*most_work, is_block ? block : nullptr, invalid_found);
            blocks_connected = true;
            // Another candidate may be the best now.
            if (invalid_found) most_work = nullptr;
            new_tip = m_chain.Tip();
        } while (m_chain.Tip() == nullptr ||
                 (starting_tip != nullptr && node::BlockIndexWorkComparator{}(m_chain.Tip(), starting_tip)));
        if (!blocks_connected) return;
    } while (new_tip != most_work);
    m_chainman.CheckBlockIndex();
    FlushStateToDisk(FlushStateMode::PERIODIC);
}

// ChainstateManager

ChainstateManager::ChainstateManager(Options options, node::BlockManager::Options blockman_options)
    : m_options{std::move(options)}, m_blockman{m_options.chainparams, std::move(blockman_options)},
      m_active_chainstate{std::make_unique<Chainstate>(m_blockman, *this)}
{
}

void ChainstateManager::LoadBlockIndex()
{
    AssertLockHeld(cs_main);
    m_blockman.LoadBlockIndexDB();
    for (BlockIndex* block : m_blockman.GetAllBlockIndices()) {
        if ((block->status & BLOCK_FAILED_VALID) != 0 &&
            (m_best_invalid == nullptr || block->chain_work > m_best_invalid->chain_work)) {
            m_best_invalid = block;
        }
        if (block->IsValid(BLOCK_VALID_TREE) &&
            (m_best_header == nullptr || node::BlockIndexWorkComparator{}(m_best_header, block))) {
            m_best_header = block;
        }
    }
}

void ChainstateManager::LoadGenesisBlock()
{
    LOCK(cs_main);
    // The block index holds every block with its ancestors, so it holds the
    // genesis block unless it is empty.
    if (m_blockman.LookupBlockIndex(GetConsensus().hash_genesis_block) != nullptr) return;
    const Block& genesis = GetParams().GenesisBlock();
    const FlatFilePos pos = m_blockman.WriteBlock(genesis, 0);
    BlockIndex* index = m_blockman.AddToBlockIndex(genesis.header, m_best_header);
    ReceivedBlockTransactions(genesis, index, pos);
}

bool ChainstateManager::AcceptBlockHeader(const BlockHeader& header, BlockValidationState& state, BlockIndex** ppindex,
                                          bool min_pow_checked)
{
    AssertLockHeld(cs_main);
    const uint256 hash = header.GetHash();
    // The chain's parameters name the genesis block, which has no parent to
    // be checked against.
    if (hash != GetConsensus().hash_genesis_block) {
        if (BlockIndex* known = m_blockman.LookupBlockIndex(hash)) {
            if (ppindex != nullptr) *ppindex = known;
            if ((known->status & BLOCK_FAILED_VALID) != 0) {
                return state.Invalid(BlockValidationResult::BLOCK_CACHED_INVALID, "duplicate-invalid",
                                     "block " + hash.ToHex() + " was previously marked invalid");
            }
            return true;
        }
        if (!CheckBlockHeader(header, state, GetConsensus())) return false;
        const BlockIndex* prev = m_blockman.LookupBlockIndex(header.prev_hash);
        if (prev == nullptr) return state.Invalid(BlockValidationResult::BLOCK_MISSING_PREV, "prev-blk-not-found");
        if ((prev->status & BLOCK_FAILED_VALID) != 0) {
            return state.Invalid(BlockValidationResult::BLOCK_INVALID_PREV, "bad-prevblk");
        }
        const auto now = static_cast<uint64_t>(TicksSinceEpoch<std::chrono::seconds>(NodeClock::now()));
        if (!ContextualCheckBlockHeader(header, state, *prev, GetConsensus(), now)) return false;
    }
    if (!min_pow_checked) return state.Invalid(BlockValidationResult::BLOCK_HEADER_LOW_WORK, "too-little-chainwork");
    BlockIndex* index = m_blockman.AddToBlockIndex(header, m_best_header);
    if (ppindex != nullptr) *ppindex = index;
    return true;
}

bool ChainstateManager::ProcessNewBlockHeaders(std::span<const BlockHeader> headers, bool min_pow_checked,
                                               BlockValidationState& state, const BlockIndex** ppindex)
{
    AssertLockNotHeld(cs_main);
    LOCK(cs_main);
    for (const BlockHeader& header : headers) {
        BlockIndex* index = nullptr;
        const bool accepted = AcceptBlockHeader(header, state, &index, min_pow_checked);
        CheckBlockIndex();
        if (!accepted) return false;
        if (ppindex != nullptr) *ppindex = index;
    }
    return true;
}

bool ChainstateManager::AcceptBlock(const std::shared_ptr<const Block>& block, BlockValidationState& state,
                                    BlockIndex** ppindex, bool requested, bool* new_block, bool min_pow_checked)
{
    AssertLockHeld(cs_main);
    if (new_block != nullptr) *new_block = false;
    BlockIndex* unused = nullptr;
    BlockIndex*& index = ppindex != nullptr ? *ppindex : unused;

    const bool accepted_header = AcceptBlockHeader(block->header, state, &index, min_pow_checked);
    CheckBlockIndex();
    if (!accepted_header) return false;

    if ((index->status & BLOCK_HAVE_DATA) != 0) return true;
    // A block nobody asked for is stored only if it may soon join the chain,
    // so that nobody can fill the disk with blocks of a side or cheap chain.
    if (!requested) {
        const BlockIndex* tip = ActiveTip();
        if (tip != nullptr && index->chain_work < tip->chain_work) return true;
        if (index->height > ActiveHeight() + MIN_BLOCKS_TO_KEEP) return true;
        if (index->chain_work < MinimumChainWork()) return true;
    }

    // The genesis block, the one block without a parent, is the chain's own,
    // which its hash and the merkle root commit to: there is nothing to check
    // it against.
    if (!CheckBlock(*block, state, GetConsensus()) ||
        (index->pprev != nullptr && !ContextualCheckBlock(*block, state, *index->pprev))) {
        ActiveChainstate().InvalidBlockFound(index, state);
        return false;
    }

    if (new_block != nullptr) *new_block = true;
    const FlatFilePos pos = m_blockman.WriteBlock(*block, index->height);
    ReceivedBlockTransactions(*block, index, pos);
    CheckBlockIndex();
    return true;
}

bool ChainstateManager::ProcessNewBlock(const std::shared_ptr<const Block>& block, bool force_processing,
                                        bool min_pow_checked, bool* new_block)
{
    AssertLockNotHeld(cs_main);
    if (new_block != nullptr) *new_block = false;
    BlockValidationState state;
    // A block that fails CheckBlock is not marked failed, as in Bitcoin
    // Core: a mutated copy of a valid block fails it, and a way to mutate a
    // block nobody knows of yet would then mark the valid block failed too.
    // CheckBlock is cheap enough that remembering such a block would not
    // save much.
    if (!CheckBlock(*block, state, GetConsensus())) return false;
    {
        LOCK(cs_main);
        if (!AcceptBlock(block, state, nullptr, force_processing, new_block, min_pow_checked)) return false;
    }
    ActiveChainstate().ActivateBestChain(block);
    return true;
}

void ChainstateManager::ReceivedBlockTransactions(const Block& block, BlockIndex* index, const FlatFilePos& pos)
{
    AssertLockHeld(cs_main);
    index->tx_count = static_cast<uint32_t>(block.transactions.size());
    index->file = pos.file;
    index->data_pos = pos.pos;
    index->undo_pos = 0;
    index->status |= BLOCK_HAVE_DATA;
    index->RaiseValidity(BLOCK_VALID_TRANSACTIONS);
    m_blockman.SetDirty(*index);

    auto& unlinked = m_blockman.BlocksUnlinked();
    if (index->pprev == nullptr || index->pprev->HaveNumChainTxs()) {
        // The block can be connected, and so can every block that waited for
        // it, and for those, in turn: each gets the next sequence id, in the
        // order they came to be connectable.
        std::deque<BlockIndex*> queue{index};
        while (!queue.empty()) {
            BlockIndex* next = queue.front();
            queue.pop_front();
            next->chain_tx_count = (next->pprev != nullptr ? next->pprev->chain_tx_count : 0) + next->tx_count;
            next->sequence_id = m_block_sequence_id++;
            ActiveChainstate().TryAddBlockIndexCandidate(next);
            const auto [first, last] = unlinked.equal_range(next);
            for (auto it = first; it != last; ++it) queue.push_back(it->second);
            unlinked.erase(first, last);
        }
    } else if (index->pprev->IsValid(BLOCK_VALID_TREE)) {
        unlinked.emplace(index->pprev, index);
    }
}

void ChainstateManager::RecalculateBestHeader()
{
    AssertLockHeld(cs_main);
    m_best_header = ActiveTip();
    for (BlockIndex* block : m_blockman.GetAllBlockIndices()) {
        if ((block->status & BLOCK_FAILED_VALID) == 0 &&
            (m_best_header == nullptr || m_best_header->chain_work < block->chain_work)) {
            m_best_header = block;
        }
    }
}

void ChainstateManager::CheckBlockIndex() const
{
    if (!m_options.check_block_index) return;
    LOCK(cs_main);
    const Chain& chain = ActiveChain();
    const std::vector<const BlockIndex*> blocks = m_blockman.GetAllBlockIndices();
    // Before the tip is first set, the index holds the genesis block at most.
    if (chain.Height() < 0) {
        assert(blocks.size() <= 1);
        return;
    }

    // The best chain of headers, by height, and every other block under its
    // parent. The two may differ: the best chain of headers may have blocks
    // not yet validated.
    assert(m_best_header != nullptr);
    assert((m_best_header->status & BLOCK_FAILED_VALID) == 0);
    Chain best_header_chain;
    best_header_chain.SetTip(*m_best_header);
    std::multimap<const BlockIndex*, const BlockIndex*> forward;
    for (const BlockIndex* block : blocks) {
        if (!best_header_chain.Contains(*block)) {
            // Only the genesis block, of the best chain of headers, has no parent.
            assert(block->pprev != nullptr);
            forward.emplace(block->pprev, block);
        }
    }
    const auto best_header_chain_size = static_cast<size_t>(best_header_chain.Height() + 1);
    assert(forward.size() + best_header_chain_size == blocks.size());

    // Walk the tree depth first, the branches off the best chain of headers
    // before it, keeping the first block on the path from the genesis block
    // that has each property below. The genesis block is not raised past
    // BLOCK_VALID_TRANSACTIONS, as it is never connected.
    const BlockIndex* block = best_header_chain[0];
    assert(block != nullptr);
    size_t visited = 0;
    int height = 0;
    const BlockIndex* first_invalid = nullptr;               // failed
    const BlockIndex* first_missing = nullptr;               // without its data on disk
    const BlockIndex* first_never_processed = nullptr;       // without its transactions counted
    const BlockIndex* first_not_tree_valid = nullptr;        // below BLOCK_VALID_TREE, failed or not
    const BlockIndex* first_not_transactions_valid = nullptr; // below BLOCK_VALID_TRANSACTIONS
    const BlockIndex* first_not_chain_valid = nullptr;       // below BLOCK_VALID_CHAIN
    const BlockIndex* first_not_scripts_valid = nullptr;     // below BLOCK_VALID_SCRIPTS
    const node::BlockIndexWorkComparator worse;
    const Chainstate& chainstate = ActiveChainstate();
    const auto& unlinked = m_blockman.BlocksUnlinked();
    while (block != nullptr) {
        ++visited;
        const uint32_t level = block->status & BLOCK_VALID_MASK;
        if (first_invalid == nullptr && (block->status & BLOCK_FAILED_VALID) != 0) first_invalid = block;
        if (first_missing == nullptr && (block->status & BLOCK_HAVE_DATA) == 0) first_missing = block;
        if (first_never_processed == nullptr && block->tx_count == 0) first_never_processed = block;
        if (block->pprev != nullptr) {
            if (first_not_tree_valid == nullptr && level < BLOCK_VALID_TREE) first_not_tree_valid = block;
            if (first_not_transactions_valid == nullptr && level < BLOCK_VALID_TRANSACTIONS) {
                first_not_transactions_valid = block;
            }
            if (first_not_chain_valid == nullptr && level < BLOCK_VALID_CHAIN) first_not_chain_valid = block;
            if (first_not_scripts_valid == nullptr && level < BLOCK_VALID_SCRIPTS) first_not_scripts_valid = block;
        }

        // The genesis block is this chain's, and the chain starts at it.
        if (block->pprev == nullptr) {
            assert(block->GetBlockHash() == GetConsensus().hash_genesis_block);
            assert(chain.Genesis() == block);
        }
        // A block gets a sequence id of its own only once it can be connected.
        if (!block->HaveNumChainTxs()) assert(block->sequence_id <= SEQ_ID_INIT_FROM_DISK);
        // Without pruning, a block's data is on disk exactly when its
        // transactions are counted, and its undo data only with it.
        assert(((block->status & BLOCK_HAVE_DATA) != 0) == (block->tx_count > 0));
        assert(first_missing == first_never_processed);
        if ((block->status & BLOCK_HAVE_UNDO) != 0) assert((block->status & BLOCK_HAVE_DATA) != 0);
        // Transactions are counted exactly from BLOCK_VALID_TRANSACTIONS on,
        // and the chain's exactly when every block's are.
        assert((level >= BLOCK_VALID_TRANSACTIONS) == (block->tx_count > 0));
        assert((first_never_processed == nullptr) == block->HaveNumChainTxs());
        assert((first_not_transactions_valid == nullptr) == block->HaveNumChainTxs());
        assert(block->height == height);
        assert(block->pprev == nullptr || block->chain_work >= block->pprev->chain_work);
        assert(height < 2 || (block->pskip != nullptr && block->pskip->height < height));
        // Every block is BLOCK_VALID_TREE, and a level implies it of every ancestor.
        assert(first_not_tree_valid == nullptr);
        if (level >= BLOCK_VALID_CHAIN) assert(first_not_chain_valid == nullptr);
        if (level >= BLOCK_VALID_SCRIPTS) assert(first_not_scripts_valid == nullptr);
        // A block is failed exactly when it or an ancestor failed.
        assert(((block->status & BLOCK_FAILED_VALID) != 0) == (first_invalid != nullptr));
        // The chain's count of transactions adds up.
        if (block->pprev == nullptr) {
            assert(block->chain_tx_count == block->tx_count);
        } else if (block->pprev->chain_tx_count > 0 && block->tx_count > 0) {
            assert(block->chain_tx_count == block->pprev->chain_tx_count + block->tx_count);
        } else {
            assert(block->chain_tx_count == 0);
        }
        // No block that did not fail has more work than the best header.
        assert((block->status & BLOCK_FAILED_VALID) != 0 || block->chain_work <= m_best_header->chain_work);

        // A block as good as the tip whose transactions, and every
        // ancestor's, are counted is a candidate unless it failed; any other
        // block is not.
        if (!worse(block, chain.Tip()) && first_never_processed == nullptr) {
            if (first_invalid == nullptr) assert(chainstate.m_candidates.contains(block));
        } else {
            assert(!chainstate.m_candidates.contains(block));
        }

        // A block waits under its parent, once, exactly when it has its data
        // and an ancestor's transactions were never counted; a failed one may
        // be left waiting.
        bool found_in_unlinked = false;
        const auto [first, last] = unlinked.equal_range(block->pprev);
        for (auto it = first; it != last; ++it) {
            if (it->second == block) {
                assert(!found_in_unlinked);
                found_in_unlinked = true;
            }
        }
        if (block->pprev != nullptr && (block->status & BLOCK_HAVE_DATA) != 0 && first_never_processed != nullptr &&
            first_invalid == nullptr) {
            assert(found_in_unlinked);
        }
        if ((block->status & BLOCK_HAVE_DATA) == 0) assert(!found_in_unlinked);
        if (first_missing == nullptr) assert(!found_in_unlinked);

        // Down to the first child off the best chain of headers, or else
        // along that chain.
        const auto [child, children_end] = forward.equal_range(block);
        if (child != children_end) {
            block = child->second;
            ++height;
            continue;
        }
        if (best_header_chain.Contains(*block)) {
            ++height;
            block = best_header_chain[height];
            if (block == nullptr) break; // the best chain of headers comes last
            continue;
        }
        // A leaf: up to the first block with a child not yet visited.
        while (block != nullptr) {
            // Leaving block, which the next is not below.
            if (block == first_invalid) first_invalid = nullptr;
            if (block == first_missing) first_missing = nullptr;
            if (block == first_never_processed) first_never_processed = nullptr;
            if (block == first_not_tree_valid) first_not_tree_valid = nullptr;
            if (block == first_not_transactions_valid) first_not_transactions_valid = nullptr;
            if (block == first_not_chain_valid) first_not_chain_valid = nullptr;
            if (block == first_not_scripts_valid) first_not_scripts_valid = nullptr;
            const BlockIndex* parent = block->pprev;
            auto [sibling, siblings_end] = forward.equal_range(parent);
            while (sibling != siblings_end && sibling->second != block) ++sibling;
            assert(sibling != siblings_end); // block is one of its parent's children
            ++sibling;
            if (sibling != siblings_end) {
                block = sibling->second;
                break;
            }
            if (parent == best_header_chain[height - 1]) {
                // The parent's child on the best chain of headers comes last.
                block = best_header_chain[height];
                assert((block == nullptr) == (parent == best_header_chain.Tip()));
                break;
            }
            block = parent;
            --height;
        }
    }
    // Every block was visited.
    assert(visited == blocks.size());
}

} // namespace flow
