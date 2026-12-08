// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// db.h — persistence: the node saves/loads its state (chain, utxo set,
// mempool, received blocks, known inventory) to a file on disk. Zero
// dependencies — plain file I/O + the ledger's own serialization.
#ifndef FLOWCOIN_DB_H
#define FLOWCOIN_DB_H

#include <cstdint>
#include <string>
#include <vector>

// Whole-file I/O. write_file creates/truncates; read_file returns false if
// the path is missing.
bool write_file(const std::string& path, const std::vector<uint8_t>& bytes);
bool read_file(const std::string& path, std::vector<uint8_t>& out);

// Save/load the node-state globals (g_chain / g_utxo / g_mempool / g_blocks /
// g_known) as one blob: each section length-prefixed, in order.
bool SaveNodeState(const std::string& path);
bool LoadNodeState(const std::string& path);

#endif // FLOWCOIN_DB_H