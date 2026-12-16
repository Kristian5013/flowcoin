// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Undo data (doc/SPEC.md, section 4), after Bitcoin Core's undo.h: the coins
// a block's transactions spent, which disconnecting the block puts back into
// the UTXO set.

#ifndef FLOWCOIN_UNDO_H
#define FLOWCOIN_UNDO_H

#include <primitives/coin.h>
#include <serialize.h>

#include <vector>

namespace flow {

/** The coins one transaction spent, in the order of its inputs, each as the
 *  coins database holds it. Bitcoin Core writes a version byte that no
 *  longer means anything before each; FlowCoin has nothing to stay
 *  compatible with and leaves it out. */
struct TxUndo {
    std::vector<Coin> prevouts;

    friend bool operator==(const TxUndo&, const TxUndo&) = default;

    SERIALIZE_METHODS(TxUndo, obj) { READWRITE(obj.prevouts); }
};

/** The coins a block spent: a TxUndo for each of its transactions but the
 *  coinbase, which spends none, in the order of the block. */
struct BlockUndo {
    std::vector<TxUndo> txundo;

    friend bool operator==(const BlockUndo&, const BlockUndo&) = default;

    SERIALIZE_METHODS(BlockUndo, obj) { READWRITE(obj.txundo); }
};

} // namespace flow

#endif // FLOWCOIN_UNDO_H
