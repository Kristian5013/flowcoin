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
 * ConnectBlock: it checks each transaction's inputs, verifies its witness,
 * spends its inputs into the undo data and adds its outputs, a coinbase
 * spending nothing, and refuses a coinbase that claims more than the subsidy
 * (section 3.8) and the fees. The index gives the block's height and hash and
 * its parent; the cache must stand at the parent.
 *
 * On a failure the cache is left half applied, as in Bitcoin Core: the caller
 * (ConnectTip) applies a block into a temporary cache over the main one, so a
 * failed block leaves the main one untouched. The genesis block's coinbase is
 * never spent, so connecting the genesis block only moves the cache's best
 * block.
 */
bool ConnectBlock(const Block& block, const BlockIndex& index, CoinsViewCache& coins, BlockUndo& undo,
                  const consensus::Params& params, BlockValidationState& state);

/**
 * DisconnectBlock puts a block back off the UTXO set, after Bitcoin Core's
 * DisconnectBlock: it takes back every coin the block's transactions created
 * and puts back every coin they spent, from the undo data, in the reverse of
 * the order they spent them, so that the set is exactly what it was before
 * ConnectBlock. A coin that is missing, not the one expected, or already there
 * makes it UNCLEAN rather than an error, as Bitcoin Core's, for ReplayBlocks
 * relies on that after a flush cut short; undo data that disagrees in size is
 * FAILED.
 */
DisconnectResult DisconnectBlock(const Block& block, const BlockIndex& index, const BlockUndo& undo,
                                 CoinsViewCache& coins);

} // namespace flow

#endif // FLOWCOIN_CONNECT_H
