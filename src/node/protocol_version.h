// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// The network protocol versions, after Bitcoin Core's node/protocol_version.h.

#ifndef FLOWCOIN_NODE_PROTOCOL_VERSION_H
#define FLOWCOIN_NODE_PROTOCOL_VERSION_H

namespace flow {

/** The protocol version FlowCoin's nodes speak, in the version message. An
 *  advertisement, not a consensus rule, so it can move without a fork. */
inline constexpr int PROTOCOL_VERSION = 70017;

/** Disconnect from peers older than this proto version, as Core's
 *  MIN_PEER_PROTO_VERSION does. */
inline constexpr int MIN_PEER_PROTO_VERSION = 31800;

} // namespace flow

#endif // FLOWCOIN_NODE_PROTOCOL_VERSION_H
