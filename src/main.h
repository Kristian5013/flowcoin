// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef FLOWCOIN_MAIN_H
#define FLOWCOIN_MAIN_H

#include <cstddef>
#include <cstdint>
#include <map>
#include <set>
#include <unordered_map>
#include <vector>

#include "slh-dsa-shake-128s/slhdsa.h"       // SLHDSA sizes (genesis / validate use SLH-DSA)
#include "serialize.h" // Writer / Reader, varint
#include "uint256.h"   // Uint256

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

/* ---- ledger: transaction / block (nouns) ---- */

// Output point: 32-byte txid + u32 vout. Null outpoint (coinbase) = zero txid.
struct OutPoint {
    Uint256 txid;
    uint32_t vout;
    bool is_null() const { return txid.is_zero(); }
    bool operator==(const OutPoint& o) const
    {
        return txid.equal(o.txid) && vout == o.vout;
    }
};

// Transaction output: u64 amount || varuint scriptPubKey len || scriptPubKey.
// The script IS the output type (P2PK / P2PKH / P2SH); no separate type byte.
struct TxOut {
    uint64_t amount;
    std::vector<uint8_t> scriptPubKey;
};

// Transaction input: outpoint || varuint scriptSig len || scriptSig.
// The scriptSig (the unlocking script) is EXCLUDED from the txid-part and the
// sighash; it rides in the full serialization (wtxid).
struct TxIn {
    OutPoint prev;
    std::vector<uint8_t> scriptSig;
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

/* ---- genesis ---- */

static constexpr uint32_t GENESIS_TIME = 1700000000u; // TENTATIVE timestamp

// Zero-seed SLH-DSA keypair (genesis authorship).
void genesis_keygen(uint8_t sk[SLHDSA_SK_SIZE], uint8_t pk[SLHDSA_PK_SIZE]);

// Genesis coinbase tx: null outpoint, siglen 0, subsidy(0) output to pk.
Tx genesis_coinbase(const uint8_t pk[SLHDSA_PK_SIZE]);

// Genesis header: merkle = merkle_root([txid(coinbase)]), prev = 0, version = 1;
// nonce searched in [0, nonce_limit) so block_hash <= target(bits). Returns
// true if a nonce was found (header solved).
bool genesis_header(BlockHeader& out, const Tx& coinbase, uint32_t time,
                    uint32_t bits, uint64_t nonce_limit);

// Authorship sig: genesis sk signs the coinbase txid (32-byte message).
void genesis_sig(uint8_t sig[SLHDSA_SIG_SIZE], const uint8_t sk[SLHDSA_SK_SIZE],
                 const Uint256& txid);

/* ---- validate ---- */

// UTXO lookup callback (storage-agnostic): fills `out` for `outpoint`, or
// returns false (unspent / missing).
using utxo_get_fn = bool (*)(const OutPoint& outpoint, TxOut& out, void* ctx);

// Validate one regular tx against the UTXO set (get) + an intra-block spent
// ledger (spent is updated). Witness pk == spent pk; slhdsa_verify over sighash;
// sum(out) <= sum(in).
bool validate_tx(const Tx& tx, utxo_get_fn get, void* ctx,
                 std::vector<OutPoint>& spent);

// Validate a block: merkle == header root; PoW hash <= target(bits); tx[0] =
// coinbase (null outpoint, empty sig); each regular tx via validate_tx with a
// shared double-spend ledger. Coinbase subsidy NOT checked (v1).
bool validate_block(const Block& block, utxo_get_fn get, void* ctx);

/* ---- node: utxo set + chain (folded into main — ledger + consensus +
 *      node live together; no separate node file) ---- */

// OutPoint hash: FNV-1a over the txid bytes ‖ vout.
struct OutPointHash {
    size_t operator()(const OutPoint& op) const
    {
        uint64_t h = 1469598103934665603ULL;
        for (int i = 0; i < 32; i++) {
            h ^= op.txid.b[i];
            h *= 1099511628211ULL;
        }
        h ^= op.vout;
        h *= 1099511628211ULL;
        return size_t(h);
    }
};

// UTXO set: outpoint → output. get / put (overwrite) / del / size. (C-era:
// 16K buckets, open chaining — here std::unordered_map, the same structure
// library-provided.)
struct UtxoSet {
    std::unordered_map<OutPoint, TxOut, OutPointHash> map;

    bool get(const OutPoint& op, TxOut& out) const
    {
        auto it = map.find(op);
        if (it == map.end()) return false;
        out = it->second;
        return true;
    }
    void put(const OutPoint& op, const TxOut& out) { map[op] = out; }
    bool del(const OutPoint& op) { return map.erase(op) != 0; }
    size_t size() const { return map.size(); }
    bool empty() const { return map.empty(); }
    // persistence: varuint count || (txid || vout || amount || type || pk) per entry.
    std::vector<uint8_t> serialize() const;
    bool parse(const std::vector<uint8_t>& bytes);
};

// Adapter: UtxoSet* as a utxo_get_fn — the storage-agnostic bridge validate
// expects.
bool utxo_as_get(const OutPoint& op, TxOut& out, void* ctx);

// One block's undo entry: an outpoint the block touched + its state BEFORE the
// block. disconnect restores the prior state (put when present, del when not).
struct ChainUndo {
    OutPoint op;
    bool present = false;
    TxOut out;
};

// Chain state: connect (link + validate + apply) / disconnect (reverse it),
// height, tip, MTP. The undo log lets disconnect restore the utxo — v1
// disconnects the tip only (no best-chain reorg to a competing chain yet).
struct Chain {
    uint64_t height = 0;
    Uint256 tip; // tip block hash (zero = no blocks connected)

    static constexpr size_t TIME_RING = 11; // MTP window
    std::vector<uint32_t> times;

    // undo log: per connected block, the prior state of every outpoint it
    // touched. Runtime only (not persisted) — a restart loses it.
    std::vector<std::vector<ChainUndo>> undo;

    bool connect(const Block& block, const Uint256& expected_prev, UtxoSet& utxo);
    bool disconnect(const Block& block, UtxoSet& utxo); // reverse connect (the tip)
    bool disconnect_to(uint64_t height, const std::map<Uint256, Block>& blocks,
                       UtxoSet& utxo);   // disconnect down to height (reorg)
    uint32_t mtp() const;
    void push_time(uint32_t t);
    void pop_time();
    // persistence: height || tip || varuint count || u32 times.
    std::vector<uint8_t> serialize() const;
    bool parse(const std::vector<uint8_t>& bytes);
};

// Mempool: validate-on-add + double-spend ledger + pool storage
// (serialize → parse). v1: in-memory.
struct Mempool {
    std::vector<Tx> pool;

    // add: reject a duplicate txid; validate_tx against the utxo + the pool's
    // double-spend ledger; push on success.
    bool add(const Tx& tx, UtxoSet& utxo);
    bool contains(const Uint256& id) const;
    bool remove(const Uint256& id);
    void clear();
    size_t size() const { return pool.size(); }
    bool empty() const { return pool.empty(); }

    // pool storage: varuint count ‖ tx_serialize(full) per tx.
    std::vector<uint8_t> serialize() const;
    bool parse(const std::vector<uint8_t>& bytes);
};

/* ---- node state: the running node's singletons (defined in main.cpp) ---- */

extern UtxoSet g_utxo;
extern Chain g_chain;
extern Mempool g_mempool;
extern std::map<Uint256, Block> g_blocks; // received blocks (getdata serves them)
extern std::set<Uint256> g_known;         // inventory seen/held (inv dedup)

// Reorg to the best (longest) chain through g_blocks: disconnect the active
// chain back to the fork, connect the best chain forward. True if a reorg
// happened. (v1: longest-chain wins; no difficulty, no orphan handling.)
bool ReorgToBestChain(UtxoSet& utxo);

/* ---- ledger ---- */

// Block subsidy at a height: INITIAL_REWARD, halved every HALVING_INTERVAL.
int64_t subsidy(uint64_t height);

#endif // FLOWCOIN_MAIN_H