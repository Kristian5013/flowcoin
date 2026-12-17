// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Validation (doc/SPEC.md, sections 3.6, 3.8 and 4), after Bitcoin Core's
// validation.cpp: the rules a block must follow given the chain it extends,
// the subsidy, connecting blocks to the UTXO set and taking them back off,
// and replaying blocks over a coins database that a flush cut short.

#ifndef FLOWCOIN_VALIDATION_H
#define FLOWCOIN_VALIDATION_H

#include <consensus/amount.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <undo.h>

#include <cstdint>

namespace flow {

namespace node {
class BlockManager;
} // namespace node

class BlockIndex;
struct Block;
struct BlockHeader;
class CoinsView;
class CoinsViewCache;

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

} // namespace flow

#endif // FLOWCOIN_VALIDATION_H
