// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Validation (doc/SPEC.md, sections 3.6, 3.8 and 4), after Bitcoin Core's
// validation.cpp: the rules a block must follow given the chain it extends,
// the subsidy, connecting blocks to the UTXO set and taking them back off,
// replaying blocks over a coins database that a flush cut short, the
// chainstate, which takes headers and blocks in, moves the tip, and writes
// itself to disk, and the check of its last blocks.

#ifndef FLOWCOIN_VALIDATION_H
#define FLOWCOIN_VALIDATION_H

#include <arith_uint256.h>
#include <chain.h>
#include <coins.h>
#include <consensus/amount.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <flatfile.h>
#include <kernel/chainparams.h>
#include <kernel/cs_main.h>
#include <node/blockstorage.h>
#include <primitives/block.h>
#include <sync.h>
#include <txdb.h>
#include <undo.h>
#include <util/time.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <set>
#include <span>

namespace flow {

/** How far ahead of the tip a block that nobody asked for may be and still
 *  be stored, after Bitcoin Core's MIN_BLOCKS_TO_KEEP, the blocks below the
 *  tip that pruning keeps: two days of blocks. */
inline constexpr int MIN_BLOCKS_TO_KEEP{288};

/** The subsidy of the block at height: 50 FLC, halved every subsidy_halving_interval blocks. */
Amount GetBlockSubsidy(int height, const consensus::Params& params);

/**
 * The rules a header must follow given its parent prev, after Bitcoin
 * Core's ContextualCheckBlockHeader, in this order:
 *
 * - its bits are those GetNextWorkRequired gives;
 * - its time is later than prev's median time past;
 * - its time is at most MAX_FUTURE_BLOCK_TIME past now, the node's clock.
 *
 * A failure of the last rule is BLOCK_TIME_FUTURE, the others are
 * BLOCK_INVALID_HEADER.
 */
bool ContextualCheckBlockHeader(const BlockHeader& header, BlockValidationState& state, const BlockIndex& prev,
                                const consensus::Params& params, uint64_t now);

/**
 * The rules a block that passed CheckBlock must follow given its parent
 * prev, after Bitcoin Core's ContextualCheckBlock, in this order:
 *
 * - every transaction is final at the block's height and prev's median
 *   time past;
 * - the coinbase's locktime is the block's height.
 *
 * Every failure is BLOCK_CONSENSUS.
 */
bool ContextualCheckBlock(const Block& block, BlockValidationState& state, const BlockIndex& prev);

/** What disconnecting a block did, after Bitcoin Core's DisconnectResult. */
enum class DisconnectResult {
    OK,      ///< the block came off cleanly, the UTXO set as it was before
    UNCLEAN, ///< a coin was missing, not the one expected, or already there
    FAILED,  ///< the block and its undo data disagree in size
};

/**
 * ConnectBlock applies a block to the UTXO set, after Bitcoin Core's
 * ConnectBlock. It checks the block again with CheckBlock, as Core does: read
 * back from the block files, a block is guarded against damage there only by
 * its header's hash and by the merkle root, so a damaged one comes out
 * BLOCK_MUTATED, which says nothing about the block its hash names. Then it
 * checks each transaction's inputs, verifies its witnesses, spends its inputs
 * into the undo data and adds its outputs, a coinbase spending nothing, and
 * refuses a coinbase that claims more than the subsidy (section 3.8) and the
 * fees. The undo data comes back with the coins each transaction but the
 * coinbase spent, and the cache's best block moves to the block.
 *
 * The block must be the one index names, and the cache must stand at its
 * parent, at no block for the genesis block; either mistake is the caller's,
 * a std::logic_error. The block must also have passed ContextualCheckBlock,
 * which this does not run again, as Core's does not. The genesis block's
 * coinbase is never spent, so connecting the genesis block only moves the
 * cache's best block.
 *
 * On a failure the cache is left half applied, as in Bitcoin Core: the caller
 * (ConnectTip) applies a block into a temporary cache over the main one, so a
 * failed block leaves the main one untouched.
 */
bool ConnectBlock(const Block& block, const BlockIndex& index, CoinsViewCache& coins, BlockUndo& undo,
                  const consensus::Params& params, BlockValidationState& state);

/**
 * DisconnectBlock puts a block back off the UTXO set, after Bitcoin Core's
 * DisconnectBlock: it takes back every coin the block's transactions created
 * and puts back every coin they spent, from the undo data, in the reverse of
 * the order they spent them, so that the set is exactly what it was before
 * ConnectBlock, and moves the cache's best block back to the parent.
 *
 * A coin that is missing, not the one expected, or already there, in the
 * cache or beneath it, makes it UNCLEAN rather than an error, as in Core:
 * ReplayBlocks takes blocks back over the coins a flush cut short left
 * behind. A coin put back over one already there replaces it, and is not
 * FRESH. Undo data that disagrees in size with the block is FAILED, with the
 * cache left half changed, so the caller works in a temporary cache, as for
 * ConnectBlock. The block must be the one index names, and not the genesis
 * block, which is never disconnected; either mistake is a std::logic_error.
 */
DisconnectResult DisconnectBlock(const Block& block, const BlockIndex& index, const BlockUndo& undo,
                                 CoinsViewCache& coins);

/**
 * ReplayBlocks brings a coins database that a flush cut short to the block
 * the flush moved to, after Bitcoin Core's ReplayBlocks. Such a database
 * names two blocks (CoinsView::GetHeadBlocks), the block the flush moved to
 * and the block it moved from, null for a first flush, and holds the coins
 * of the two mixed. ReplayBlocks takes the blocks from the old block down to
 * the last block the two share back off, with DisconnectBlock and their undo
 * data, and then rolls the blocks from there up to the new block forward, as
 * Core's RollforwardBlock does: it spends a block's inputs where they are
 * still unspent and adds its outputs over whatever is there. A coin written
 * or erased twice is written or erased once, so each block leaves the coins
 * as they were before it or after it, whatever part of it the flush wrote;
 * the database ends with the UTXO set of the new block, flushed to it. The
 * blocks are not checked again: each was connected once. A database that
 * names no heads, at a block or new, is left alone; a replay cut short
 * leaves the same two heads, and is run again.
 *
 * Every failure throws, where Core logs it and returns false: a head block
 * that blockman does not hold, or heads that are not two, as DBError; undo
 * data that disagrees in size with its block as node::BlockFileError, as a
 * block or undo data that cannot be read.
 */
void ReplayBlocks(CoinsView& db, const node::BlockManager& blockman);

/** What a call of FlushStateToDisk may write, after Bitcoin Core's
 *  FlushStateMode. */
enum class FlushStateMode {
    NONE,        ///< nothing
    IF_NEEDED,   ///< everything, emptying the cache, if the cache is over its limit
    PERIODIC,    ///< everything, emptying the cache if it is near its limit, or once the time has come
    FORCE_FLUSH, ///< everything, emptying the cache
    FORCE_SYNC,  ///< everything, keeping the cache
};

/** How full the cache of the UTXO set is, after Bitcoin Core's
 *  CoinsCacheSizeState. */
enum class CoinsCacheSizeState {
    OK,       ///< below LargeCoinsCacheThreshold
    LARGE,    ///< past it
    CRITICAL, ///< over its limit
};

/** The memory past which a cache with total_space of it is near its limit,
 *  after Bitcoin Core's LargeCoinsCacheThreshold: within a tenth of it, or,
 *  for a cache over 100 MiB, within 10 MiB, the room a block may need. */
constexpr int64_t LargeCoinsCacheThreshold(int64_t total_space) noexcept
{
    constexpr int64_t MAX_BLOCK_COINSDB_USAGE_BYTES{int64_t{10} << 20};
    return std::max(total_space * 9 / 10, total_space - MAX_BLOCK_COINSDB_USAGE_BYTES);
}

/** The window for the next periodic write of the chainstate after the
 *  last, after Bitcoin Core's: a random time in it, so that the nodes of
 *  the network do not settle into a few groups that write at once. */
inline constexpr std::chrono::minutes DATABASE_WRITE_INTERVAL_MIN{50};
inline constexpr std::chrono::minutes DATABASE_WRITE_INTERVAL_MAX{70};

/** How many blocks a node checks when it starts, the tip and those below
 *  it, and how thoroughly (VerifyDB), unless told otherwise, as in Bitcoin
 *  Core (-checkblocks, -checklevel). */
inline constexpr int DEFAULT_CHECKBLOCKS{6};
inline constexpr int DEFAULT_CHECKLEVEL{3};

/** What VerifyDB found, after Bitcoin Core's VerifyDBResult. Bitcoin Core
 *  has two more: one for an interrupt, which FlowCoin has no way to ask for
 *  yet, and one for blocks whose data pruning or a snapshot left out, which
 *  FlowCoin's chain never lacks. */
enum class VerifyDBResult {
    SUCCESS,            ///< every check passed
    CORRUPTED_BLOCK_DB, ///< a check failed
    SKIPPED_L3_CHECKS,  ///< the checks made passed, but the cache had no room for some of levels 3 and 4
};

class Chainstate;
class ChainstateManager;

/**
 * Check the last check_depth blocks of chainstate's chain, from the tip
 * down, against the block files and the UTXO set, after Bitcoin Core's
 * CVerifyDB::VerifyDB; a depth of 0 or less, or past the tip's height,
 * checks every block but the genesis block, which is never connected. Each
 * level adds to the checks of those below it:
 *
 * - 0: the block reads back from its block file, as the block its index
 *   names;
 * - 1: it passes CheckBlock, which a damaged transaction fails;
 * - 2: its undo data reads back and matches its checksum;
 * - 3: the blocks come off coinsview cleanly (DisconnectBlock), one after
 *   another in a cache over it, as long as that cache and the cache of the
 *   UTXO set together use no more memory than InitCoinsCache gave the
 *   latter, as in Bitcoin Core; the rest are not taken off;
 * - 4: once every block came off, they connect again (ConnectBlock), their
 *   witnesses verified.
 *
 * A level below 0 checks what 0 does, and one above 4 what 4 does; a chain
 * of the genesis block alone, or none, has nothing to check. coinsview must
 * stand at the tip, and its coins are left as they are. Bitcoin Core passes
 * a block without undo data at level 2, as pruning or a snapshot may leave
 * one; FlowCoin keeps the undo data of every block of the chain but the
 * genesis block, so a block without it fails. Bitcoin Core logs which block
 * failed and why; FlowCoin has no log yet. Throws DBError when coinsview
 * cannot be read.
 */
[[nodiscard]] VerifyDBResult VerifyDB(Chainstate& chainstate, const consensus::Params& params, CoinsView& coinsview,
                                      int check_level, int check_depth) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

/**
 * The chain the node follows, its UTXO set, and the blocks its tip may move
 * to, after Bitcoin Core's Chainstate. The candidates are every block with
 * as much work as the tip or more, by BlockIndexWorkComparator, whose
 * transactions, and every ancestor's, are counted: the tip and the blocks it
 * may move to. A candidate may have failed since it was added, or descend
 * from one that did; FindMostWorkChain drops it when it comes to it, as in
 * Bitcoin Core. Everything here is guarded by cs_main.
 */
class Chainstate
{
public:
    Chainstate(node::BlockManager& blockman, ChainstateManager& chainman);
    Chainstate(const Chainstate&) = delete;
    Chainstate& operator=(const Chainstate&) = delete;

    /** The candidates for the tip, the best last. */
    const std::set<BlockIndex*, node::BlockIndexWorkComparator>& Candidates() const EXCLUSIVE_LOCKS_REQUIRED(cs_main)
    {
        return m_candidates;
    }

    /** Add block to the candidates unless it has less work than the tip, by
     *  BlockIndexWorkComparator; with no tip, add it. Its transactions, and
     *  every ancestor's, must be counted. */
    void TryAddBlockIndexCandidate(BlockIndex* block) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /** Drop every candidate that is worse than the tip, which the chain must
     *  have; the tip itself stays, for the chain to go back to when a move to
     *  a better block fails. */
    void PruneBlockIndexCandidates() EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /** Mark every descendant of invalid_block BLOCK_FAILED_VALID, to be
     *  written with the next write of the block index. */
    void SetBlockFailureFlags(BlockIndex* invalid_block) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /**
     * Open the UTXO set's database, in the chainstate directory of the data
     * directory, after Bitcoin Core's InitCoinsDB, with cache_bytes of
     * memory for LevelDB and its values masked, as Bitcoin Core masks them.
     * The cache in front of it comes with InitCoinsCache, once the database
     * is known to be sound. Throws DBError when it cannot be opened.
     */
    void InitCoinsDB(size_t cache_bytes, CoinsViewDB::Options options = {});
    /** Put the cache of the UTXO set in front of its database, after Bitcoin
     *  Core's InitCoinsCache, with cache_size_bytes of memory for it before
     *  it must be written out. */
    void InitCoinsCache(size_t cache_size_bytes) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /** The cache of the UTXO set, which stands at the tip. */
    CoinsViewCache& CoinsTip() EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /** The UTXO set's database. */
    CoinsViewDB& CoinsDB() EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /** How full the cache of the UTXO set is, after Bitcoin Core's
     *  GetCoinsCacheSizeState: for the memory InitCoinsCache gave it, or for
     *  max_coins_cache_size_bytes. */
    CoinsCacheSizeState GetCoinsCacheSizeState() EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    CoinsCacheSizeState GetCoinsCacheSizeState(size_t max_coins_cache_size_bytes) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /**
     * Write the chainstate to disk as mode says, after Bitcoin Core's
     * FlushStateToDisk: the block and undo data of the last block file
     * first, then the block index, which points into them, then the UTXO
     * set, which stands at a block the block index holds, so that a crash
     * at any point leaves a chainstate the node can start from. The cache of
     * the UTXO set is emptied when it is near or over its limit, and when
     * mode is FORCE_FLUSH; otherwise what it holds is kept, written. The
     * next periodic write is set for a random time in DATABASE_WRITE_INTERVAL
     * after each write, and after the first call. Throws where Bitcoin Core
     * shuts the node down: DBError when the disk is nearly full or a
     * database write fails, node::BlockFileError when the block files cannot
     * be flushed.
     */
    void FlushStateToDisk(FlushStateMode mode);
    /** Write the chainstate to disk now, emptying the cache of the UTXO set
     *  with wipe_cache, after Bitcoin Core's ForceFlushStateToDisk. */
    void ForceFlushStateToDisk(bool wipe_cache = true);

    /**
     * Make the block the UTXO set stands at the tip, after Bitcoin Core's
     * LoadChainTip, when the node starts over a UTXO set that stands at a
     * block. The tip and its ancestors get SEQ_ID_BEST_CHAIN_FROM_DISK, so
     * that the chain the node was on stays ahead of blocks of the same work,
     * as in Bitcoin Core; the candidates, which sequence ids order, must be
     * empty. False when the block index does not hold the block.
     */
    bool LoadChainTip() EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /** Make every block of the block index that can be connected, and is as
     *  good as the tip, a candidate, after Bitcoin Core's
     *  PopulateBlockIndexCandidates, when the node starts, once the tip is
     *  loaded. */
    void PopulateBlockIndexCandidates() EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /**
     * Move the tip to the best candidate, after Bitcoin Core's
     * ActivateBestChain: take the chain's blocks off down to the fork with
     * it, connect the candidate's blocks, and, when one breaks a consensus
     * rule, which marks it and its descendants failed, go on to the best
     * candidate left, until the tip is the best candidate. cs_main is let go
     * of between steps, once the tip is no worse than it was when it was
     * taken, so that other threads are not held up for long, and
     * m_chainstate_mutex keeps a second caller out meanwhile. block, when
     * given, is the block of a candidate, connected without being read back
     * from disk. Once it has moved the tip, it checks the block index
     * (ChainstateManager::CheckBlockIndex) and writes the chainstate if the
     * time has come (FlushStateToDisk with PERIODIC). A system failure, such
     * as a block or undo data that cannot be read, throws where Bitcoin Core
     * shuts the node down, the tip and the UTXO set at the last block
     * connected or taken off.
     */
    void ActivateBestChain(std::shared_ptr<const Block> block = nullptr)
        EXCLUSIVE_LOCKS_REQUIRED(!m_chainstate_mutex)
        LOCKS_EXCLUDED(cs_main);

    /**
     * Take the tip's block off the UTXO set and off the chain, with its undo
     * data, after Bitcoin Core's DisconnectTip, and write the chainstate if
     * the cache of the UTXO set is over its limit (FlushStateToDisk with
     * IF_NEEDED). The tip must not be the genesis block. Throws
     * BlockFileError when the block or its undo data cannot be read or
     * disagree in size, and DBError when the UTXO set does not hold what the
     * undo data says; nothing changes then.
     */
    void DisconnectTip() EXCLUSIVE_LOCKS_REQUIRED(cs_main);

private:
    /**
     * Connect index's block, whose parent is the tip, after Bitcoin Core's
     * ConnectTip: read it from disk unless block is given, and apply it to
     * the UTXO set through a cache of its own, written to CoinsTip only if
     * the block passes; write its undo data and raise it to
     * BLOCK_VALID_SCRIPTS, except the genesis block, whose coinbase is never
     * spent; write the chainstate if the cache of the UTXO set is over its
     * limit (FlushStateToDisk with IF_NEEDED); and make it the tip. A block
     * that breaks a consensus rule is marked failed (InvalidBlockFound), and
     * false returned with state saying why. A block that comes out mutated
     * was damaged on disk, since ProcessNewBlock passes only blocks that
     * passed CheckBlock: BlockFileError.
     */
    bool ConnectTip(BlockValidationState& state, BlockIndex* index, std::shared_ptr<const Block> block)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /**
     * The candidate with the most work that has no failed block off the
     * chain, after Bitcoin Core's FindMostWorkChain. A candidate over a
     * failed block is dropped, with the blocks down to it, and may become
     * the best failed block. Null when no candidate is left.
     */
    BlockIndex* FindMostWorkChain() EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /**
     * Move the tip towards most_work, after Bitcoin Core's
     * ActivateBestChainStep: take the chain's blocks off down to the fork
     * with it, then connect its ancestors up from there, 32 at a time, until
     * the tip has more work than it had, most_work is the tip, or a block
     * fails: then invalid_found is set, the tip stays at the failed block's
     * parent, and InvalidChainFound takes the highest block of the 32, the
     * failed block or a descendant, so that the best failed block has as
     * much work as they have.
     */
    void ActivateBestChainStep(BlockIndex& most_work, const std::shared_ptr<const Block>& block, bool& invalid_found)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /** Mark block BLOCK_FAILED_VALID for the reason in state, unless it was
     *  BLOCK_MUTATED, which says nothing about the block its hash names; drop
     *  it from the candidates, and go on as InvalidChainFound does. */
    void InvalidBlockFound(BlockIndex* block, const BlockValidationState& state) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /** Mark every descendant of the failed block failed too, keep it if it
     *  has the most work of the failed blocks, and find the best header again
     *  if that descends from it. */
    void InvalidChainFound(BlockIndex* block) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    node::BlockManager& m_blockman;
    ChainstateManager& m_chainman;
    /** Held through ActivateBestChain, which lets go of cs_main between steps. */
    Mutex m_chainstate_mutex;
    Chain m_chain GUARDED_BY(cs_main);
    std::set<BlockIndex*, node::BlockIndexWorkComparator> m_candidates GUARDED_BY(cs_main);
    std::unique_ptr<CoinsViewDB> m_coins_db GUARDED_BY(cs_main);
    std::unique_ptr<CoinsViewCache> m_coins_tip GUARDED_BY(cs_main);
    size_t m_coins_tip_cache_size_bytes GUARDED_BY(cs_main){0};
    /** When FlushStateToDisk writes for PERIODIC; not yet set. */
    NodeClock::time_point m_next_write GUARDED_BY(cs_main){NodeClock::time_point::max()};

    friend ChainstateManager;
    friend VerifyDBResult VerifyDB(Chainstate& chainstate, const consensus::Params& params, CoinsView& coinsview,
                                   int check_level, int check_depth);
};

/**
 * The node's chainstate and the block index it stands on, after Bitcoin
 * Core's ChainstateManager: it owns the block manager, takes headers and
 * blocks in, and keeps the header with the most work and the failed block
 * with the most. Bitcoin Core keeps a second chainstate while it validates
 * the blocks below an assumeutxo snapshot; FlowCoin has none such, and one
 * chainstate.
 *
 * A system failure, such as a block that cannot be written, throws, as the
 * block manager's do, where Bitcoin Core shuts the node down; the block
 * index holds then what was done before it.
 */
class ChainstateManager
{
public:
    struct Options {
        const ChainParams& chainparams;
        /** The node's data directory, whose chainstate directory holds the
         *  UTXO set's database. */
        std::filesystem::path datadir{};
        /** Check every invariant of the block index after each change to it
         *  (CheckBlockIndex), as Bitcoin Core does on regtest and with
         *  -checkblockindex: slow, for tests. */
        bool check_block_index{false};
        /** The least work a chain must have for a block of it that nobody
         *  asked for to be stored, after Bitcoin Core's -minimumchainwork. */
        arith_uint256 minimum_chain_work{};
    };

    /** A chainstate of blockman_options' blocks directory, empty until
     *  LoadBlockIndex and LoadGenesisBlock. chainparams must outlive it. */
    ChainstateManager(Options options, node::BlockManager::Options blockman_options);
    ChainstateManager(const ChainstateManager&) = delete;
    ChainstateManager& operator=(const ChainstateManager&) = delete;

    const ChainParams& GetParams() const noexcept { return m_options.chainparams; }
    const consensus::Params& GetConsensus() const noexcept { return GetParams().GetConsensus(); }
    const arith_uint256& MinimumChainWork() const noexcept { return m_options.minimum_chain_work; }
    RecursiveMutex& GetMutex() const LOCK_RETURNED(cs_main) { return cs_main; }

    /** The block files and the block index; their calls need cs_main. */
    node::BlockManager& GetBlockManager() noexcept { return m_blockman; }
    const node::BlockManager& GetBlockManager() const noexcept { return m_blockman; }

    Chainstate& ActiveChainstate() const noexcept { return *m_active_chainstate; }
    /** The chain the node follows; empty until its tip is first set. */
    Chain& ActiveChain() const EXCLUSIVE_LOCKS_REQUIRED(cs_main) { return m_active_chainstate->m_chain; }
    int ActiveHeight() const EXCLUSIVE_LOCKS_REQUIRED(cs_main) { return ActiveChain().Height(); }
    BlockIndex* ActiveTip() const EXCLUSIVE_LOCKS_REQUIRED(cs_main) { return ActiveChain().Tip(); }

    /** The header with the most work of those that did not fail, its block
     *  on disk or not; null for an empty block index. */
    BlockIndex* BestHeader() const EXCLUSIVE_LOCKS_REQUIRED(cs_main) { return m_best_header; }
    /** The failed block with the most work; null if none failed. */
    BlockIndex* BestInvalid() const EXCLUSIVE_LOCKS_REQUIRED(cs_main) { return m_best_invalid; }

    /** Load the block index from its database (BlockManager::LoadBlockIndexDB),
     *  and find the best header and the best failed block in it, after
     *  Bitcoin Core's LoadBlockIndex. */
    void LoadBlockIndex() EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /** Write the chain's genesis block to the block files and add it to the
     *  block index, with its transactions counted, unless the block index
     *  holds it already, after Bitcoin Core's LoadGenesisBlock. */
    void LoadGenesisBlock();

    /**
     * Take headers in, one after another, after Bitcoin Core's
     * ProcessNewBlockHeaders, until one fails, as AcceptBlockHeader does:
     * false then, with state saying why. ppindex, when given, is set to the
     * block of the last header taken; min_pow_checked says that the headers
     * are of a chain with enough work, as AcceptBlockHeader needs.
     */
    bool ProcessNewBlockHeaders(std::span<const BlockHeader> headers, bool min_pow_checked, BlockValidationState& state,
                                const BlockIndex** ppindex = nullptr) LOCKS_EXCLUDED(cs_main);

    /**
     * Take a block in, after Bitcoin Core's AcceptBlock: its header as
     * AcceptBlockHeader takes it, and then, unless the block is on disk
     * already, CheckBlock and ContextualCheckBlock; a block that passes is
     * written to the block files and its transactions counted
     * (ReceivedBlockTransactions). A block that fails is marked
     * BLOCK_FAILED_VALID, with its descendants, unless it was BLOCK_MUTATED.
     * A block nobody asked for (requested false) is not stored, and true
     * returned, when it has less work than the tip, is more than
     * MIN_BLOCKS_TO_KEEP blocks past it, or has less work than
     * MinimumChainWork: it is unlikely to join the chain soon, and storing
     * it would let anyone fill the disk. ppindex, when given, is set to the
     * block's index once its header is in, and new_block to whether the
     * block was written. Bitcoin Core takes a position too, for a block
     * read back from a block file by -reindex or -loadblock; FlowCoin has
     * neither yet.
     */
    bool AcceptBlock(const std::shared_ptr<const Block>& block, BlockValidationState& state, BlockIndex** ppindex,
                     bool requested, bool* new_block, bool min_pow_checked) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /**
     * Take a block in and move the tip, after Bitcoin Core's
     * ProcessNewBlock: CheckBlock, then AcceptBlock, force_processing for
     * requested, then ActivateBestChain. A block that fails CheckBlock, as a
     * mutated copy of a valid block does, is neither stored nor marked, as
     * in Bitcoin Core: false then, as when AcceptBlock refuses the block.
     * CheckBlock runs before cs_main is taken: Bitcoin Core runs it under
     * cs_main only for the mark it leaves on a block it checked, which
     * FlowCoin's blocks do not carry. new_block, when given, is set to
     * whether the block was written. A system failure throws, as
     * ActivateBestChain's do.
     */
    bool ProcessNewBlock(const std::shared_ptr<const Block>& block, bool force_processing, bool min_pow_checked,
                         bool* new_block = nullptr) LOCKS_EXCLUDED(cs_main);

    /**
     * Record that block, at pos in the block files, is the data of index,
     * and raise index to BLOCK_VALID_TRANSACTIONS, after Bitcoin Core's
     * ReceivedBlockTransactions. When its parent's chain of transactions is
     * counted, or it is the genesis block, the chain's transactions are
     * counted up to it, and up to every block that waited for it, each in
     * turn given the next sequence id and made a candidate for the tip;
     * otherwise it waits under its parent, unless the parent failed.
     */
    void ReceivedBlockTransactions(const Block& block, BlockIndex* index, const FlatFilePos& pos)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /** Set the best header to the block with the most work of those that did
     *  not fail, starting from the tip, after Bitcoin Core's
     *  RecalculateBestHeader. */
    void RecalculateBestHeader() EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /**
     * When Options::check_block_index is set, check every invariant of the
     * block index, the candidates and the blocks waiting for an ancestor, in
     * one walk of the tree of blocks, after Bitcoin Core's CheckBlockIndex,
     * and abort on the first that does not hold. FlowCoin does not prune, so
     * a block's data is on disk exactly when its transactions are counted.
     * Before the tip is first set, it checks only that the index holds the
     * genesis block at most.
     */
    void CheckBlockIndex() const;

private:
    /**
     * Take a header in, after Bitcoin Core's AcceptBlockHeader. A header
     * known already is taken as it is, unless its block failed
     * (BLOCK_CACHED_INVALID); the genesis block's is taken unchecked. Any
     * other must pass CheckBlockHeader, have a parent in the block index
     * (BLOCK_MISSING_PREV) that did not fail (BLOCK_INVALID_PREV), and pass
     * ContextualCheckBlockHeader at the node's clock; then, unless
     * min_pow_checked says that it is of a chain with enough work, it is not
     * added (BLOCK_HEADER_LOW_WORK), so that nobody can fill the block index
     * with headers of a cheap chain. ppindex, when given, is set to the
     * header's block, a known one's even when it failed.
     */
    bool AcceptBlockHeader(const BlockHeader& header, BlockValidationState& state, BlockIndex** ppindex,
                           bool min_pow_checked) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    const Options m_options;
    node::BlockManager m_blockman;
    const std::unique_ptr<Chainstate> m_active_chainstate;
    BlockIndex* m_best_header GUARDED_BY(cs_main){nullptr};
    BlockIndex* m_best_invalid GUARDED_BY(cs_main){nullptr};
    /** The sequence id the next block whose transactions are counted gets. */
    int32_t m_block_sequence_id GUARDED_BY(cs_main){SEQ_ID_INIT_FROM_DISK + 1};

    friend Chainstate;
};

} // namespace flow

#endif // FLOWCOIN_VALIDATION_H
