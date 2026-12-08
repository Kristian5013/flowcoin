// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef FLOWCOIN_MAIN_H
#define FLOWCOIN_MAIN_H

#include <cstdint>
#include <vector>

#include "serialize.h" // Writer / Reader, varint
#include "util.h"      // Uint256

/* ---- money ---- */

// 8 decimals: 1 FLC = 100,000,000 base units.
static constexpr int64_t COIN = 100000000;

// Total supply: 21,000,000 FLC. Zero premine, zero dev fee.
static constexpr int64_t MAX_MONEY = 21000000 * COIN;

// Initial block reward: 50 FLC, halving every 210,000 blocks.
static constexpr int64_t INITIAL_REWARD = 50 * COIN;
static constexpr int64_t HALVING_INTERVAL = 210000;

/* ---- blocks ---- */

// 10-minute blocks; retarget every 2,016 blocks toward 600 s spacing.
static constexpr int64_t TARGET_SPACING = 600;
static constexpr int64_t RETARGET_INTERVAL = 2016;

// Block size: 128 MB, fixed.
static constexpr int64_t MAX_BLOCK_SIZE = 128 * 1024 * 1024;

/* ---- crypto (frozen parameters, FIPS 203/205) ---- */

// Sizes live with their modules: key.h (SLH-DSA) and net.h (ML-KEM
// transport). main.h keeps the ledger-facing protocol constants only.

// Output type: P2PK-SLH-DSA-128s (the only type).
static constexpr uint8_t OUT_TYPE_P2PK = 0x00;

/* ---- ledger: transaction / block (nouns) ---- */

// Output point: 32-byte txid + u32 vout. Null outpoint (coinbase) = zero txid.
struct OutPoint {
    Uint256 txid;
    uint32_t vout;
    bool is_null() const { return txid.is_zero(); }
};

// Transaction output: u64 amount || u8 type || pk (32 B, full — P2PK; no hash).
struct TxOut {
    uint64_t amount;
    uint8_t type; // OUT_TYPE_P2PK (the only type)
    uint8_t pk[32];
};

// Transaction input: outpoint || u16 siglen || sig || witness pk (32 B).
// The witness (sig; pk always 32 B) is EXCLUDED from the txid-part and the
// sighash; it rides in the full serialization (wtxid). siglen = sig.size().
struct TxIn {
    OutPoint prev;
    std::vector<uint8_t> sig; // u16 siglen on the wire = sig.size()
    uint8_t pk[32];           // witness pk; must equal the spent output's pk
};

// Transaction: u32 version || varuint nin || txins || varuint nout ||
// txouts || u32 locktime.
struct Tx {
    uint32_t version;
    std::vector<TxIn> vin;
    std::vector<TxOut> vout;
    uint32_t locktime;
};

// Block header (80 B): version || prev(32) || merkle(32) || time(u32) ||
// bits(u32) || nonce(u32).
struct BlockHeader {
    uint32_t version;
    Uint256 prev;
    Uint256 merkle;
    uint32_t time;
    uint32_t bits;
    uint32_t nonce;
};

struct Block {
    BlockHeader header;
    std::vector<Tx> txs;
};

/* ---- serialization + ids ---- */

// full = false → txid-part (inputs as outpoints only, no witness);
// full = true  → the complete serialization (witness included).
std::vector<uint8_t> tx_serialize(const Tx& tx, bool full);
void tx_deserialize(Tx& tx, Reader& r, bool full);

Uint256 txid(const Tx& tx); // SHAKE256(txid-part, 32)
Uint256 wtxid(const Tx& tx); // SHAKE256(full, 32)
// SHAKE256(txid-part || u32 idx || u32 htype, 32) — the witness does not ride.
Uint256 sighash(const Tx& tx, uint32_t idx, uint32_t htype);

// Merkle root: pairwise SHAKE256 over txids; an odd node is duplicated.
Uint256 merkle_root(const std::vector<Uint256>& txids);

std::vector<uint8_t> header_serialize(const BlockHeader& h); // 80 B
void header_deserialize(BlockHeader& h, Reader& r);
Uint256 block_hash(const BlockHeader& h); // SHAKE256(header, 32)

// Block = header || varuint ntx || tx[] (full serialization per tx).
std::vector<uint8_t> block_serialize(const Block& b);
void block_deserialize(Block& b, Reader& r);

/* ---- PoW: target / bits ---- */

// Compact-bits clamp (retarget / bits_from_target guard; exponent byte).
// TENTATIVE: genesis ~2^214.7 sits at exp 0x1B; DEMO_BITS 0x1E00FFFF is the
// easy ceiling. Pin the exact range with Kristian.
static constexpr uint32_t BITS_LO = 0x1B000000;
static constexpr uint32_t BITS_HI = 0x1E000000;

Uint256 target_from_bits(uint32_t bits); // compact (exp+man) → LE256
uint32_t bits_from_target(const Uint256& target); // LE256 → compact; round-trip
bool pow_ok(const Uint256& hash, uint32_t bits); // hash <= target(bits)

// Retarget: new = tgt * span / want, want = (RETARGET_INTERVAL-1)*TARGET_SPACING,
// span clamped to [want/4, 4*want] (time-warp guard).
Uint256 retarget(const Uint256& tgt, uint64_t span);

/* ---- ledger ---- */

// Block subsidy at a height: INITIAL_REWARD, halved every HALVING_INTERVAL.
int64_t subsidy(uint64_t height);

#endif // FLOWCOIN_MAIN_H