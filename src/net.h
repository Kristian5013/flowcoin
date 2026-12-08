// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// net.h — P2P transport constants. Role in Bitcoin 0.1.0: net.h/net.cpp.
// Session transport = ML-KEM-768 (ephemeral per session, PFS); the full
// protocol lands with net.cpp — these sizes are frozen now (FIPS 203).

#ifndef FLOWCOIN_NET_H
#define FLOWCOIN_NET_H

// ML-KEM-768 (k=3): pk 1,184 B, sk 2,400 B, ciphertext 1,472 B.
static constexpr int MLKEM768_PK_SIZE = 1184;
static constexpr int MLKEM768_SK_SIZE = 2400;
static constexpr int MLKEM768_CT_SIZE = 1472;

#endif // FLOWCOIN_NET_H