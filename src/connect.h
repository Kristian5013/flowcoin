// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Connecting and disconnecting a block to and from the UTXO set
// (doc/SPEC.md, sections 3.6 and 4), after Bitcoin Core's ConnectBlock and
// DisconnectBlock: what ConnectTip does to the coins beneath it.

#ifndef FLOWCOIN_CONNECT_H
#define FLOWCOIN_CONNECT_H

#include <consensus/params.h>
#include <consensus/validation.h>
#include <undo.h>

namespace flow {

struct Block;
class BlockIndex;
class CoinsViewCache;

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

} // namespace flow

#endif // FLOWCOIN_CONNECT_H
