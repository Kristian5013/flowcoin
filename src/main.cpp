// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// main.cpp — the ledger: transaction / block serialization, ids (txid /
// wtxid / sighash), merkle root, block hash, and the PoW target / bits /
// retarget math.
//
// Nouns only (containers + serialization + ids + PoW math); the verbs
// (genesis, validate, address) land with the next milestone. Every hash is
// SHAKE256 on our keccak; Uint256 is the 32-byte LE integer behind them.

#include "main.h"

#include <algorithm>
#include <cstring>
#include <vector>

#include "keccak.h"
#include "script.h"   // EvalScript / ScriptP2PK (validate_tx / genesis)

int64_t subsidy(uint64_t height)
{
    return INITIAL_REWARD >> (height / HALVING_INTERVAL);
}

/* ---- serialization helpers ---- */

static void ser_outpoint(Writer& w, const OutPoint& o)
{
    w.bytes(o.txid.b, 32);
    w.u32le(o.vout);
}

static OutPoint deser_outpoint(Reader& r)
{
    OutPoint o;
    const std::span<const uint8_t> s = r.bytes(32);
    std::memcpy(o.txid.b, s.data(), 32);
    o.vout = r.u32le();
    return o;
}

static void ser_txout(Writer& w, const TxOut& o)
{
    w.u64le(o.amount);
    w.varuint(o.scriptPubKey.size());
    w.bytes(o.scriptPubKey.data(), o.scriptPubKey.size());
}

static TxOut deser_txout(Reader& r)
{
    TxOut o;
    o.amount = r.u64le();
    const uint64_t n = r.varuint();
    const std::span<const uint8_t> s = r.bytes(n);
    o.scriptPubKey.assign(s.begin(), s.end());
    return o;
}

// Witness (rides only in the full serialization): varuint scriptSig len ||
// scriptSig. The scriptSig is excluded from the txid-part and the sighash.
static void ser_witness(Writer& w, const TxIn& in)
{
    w.varuint(in.scriptSig.size());
    w.bytes(in.scriptSig.data(), in.scriptSig.size());
}

static void deser_witness(TxIn& in, Reader& r)
{
    const uint64_t n = r.varuint();
    const std::span<const uint8_t> s = r.bytes(n);
    in.scriptSig.assign(s.begin(), s.end());
}

std::vector<uint8_t> tx_serialize(const Tx& tx, bool full)
{
    Writer w;
    w.u32le(tx.version);
    w.varuint(tx.vin.size());
    for (const TxIn& in : tx.vin) {
        ser_outpoint(w, in.prev);
        if (full) ser_witness(w, in);
    }
    w.varuint(tx.vout.size());
    for (const TxOut& o : tx.vout) ser_txout(w, o);
    w.u32le(tx.locktime);
    return w.buf;
}

void tx_deserialize(Tx& tx, Reader& r, bool full)
{
    tx.version = r.u32le();
    const uint64_t nin = r.varuint();
    tx.vin.resize(nin);
    for (uint64_t i = 0; i < nin; i++) {
        tx.vin[i].prev = deser_outpoint(r);
        if (full) {
            deser_witness(tx.vin[i], r);
        } else {
            tx.vin[i].scriptSig.clear();
        }
    }
    const uint64_t nout = r.varuint();
    tx.vout.resize(nout);
    for (uint64_t i = 0; i < nout; i++) tx.vout[i] = deser_txout(r);
    tx.locktime = r.u32le();
}

/* ---- ids ---- */

static Uint256 shake256_32(const uint8_t* data, size_t len)
{
    Uint256 h;
    shake256(h.b, 32, data, len);
    return h;
}

Uint256 txid(const Tx& tx)
{
    const std::vector<uint8_t> s = tx_serialize(tx, false);
    return shake256_32(s.data(), s.size());
}

Uint256 wtxid(const Tx& tx)
{
    const std::vector<uint8_t> s = tx_serialize(tx, true);
    return shake256_32(s.data(), s.size());
}

Uint256 sighash(const Tx& tx, uint32_t idx, uint32_t htype)
{
    const std::vector<uint8_t> s = tx_serialize(tx, false);
    Writer w;
    w.bytes(s.data(), s.size());
    w.u32le(idx);
    w.u32le(htype);
    return shake256_32(w.buf.data(), w.buf.size());
}

/* ---- merkle ---- */

// Pairwise SHAKE256 over the leaf hashes; an odd node is duplicated.
Uint256 merkle_root(const std::vector<Uint256>& leaves)
{
    if (leaves.empty()) return Uint256();
    std::vector<Uint256> level = leaves;
    while (level.size() > 1) {
        std::vector<Uint256> next;
        next.reserve((level.size() + 1) / 2);
        for (size_t i = 0; i < level.size(); i += 2) {
            const Uint256& a = level[i];
            const Uint256& b = (i + 1 < level.size()) ? level[i + 1] : level[i];
            Uint256 h;
            uint8_t ab[64];
            std::memcpy(ab, a.b, 32);
            std::memcpy(ab + 32, b.b, 32);
            shake256(h.b, 32, ab, 64); // hash(a || b)
            next.push_back(h);
        }
        level.swap(next);
    }
    return level[0];
}

/* ---- block header / block ---- */

std::vector<uint8_t> header_serialize(const BlockHeader& h)
{
    Writer w;
    w.u32le(h.version);
    w.bytes(h.prev.b, 32);
    w.bytes(h.merkle.b, 32);
    w.u32le(h.time);
    w.u32le(h.bits);
    w.u32le(h.nonce);
    return w.buf; // 80 B
}

void header_deserialize(BlockHeader& h, Reader& r)
{
    h.version = r.u32le();
    const std::span<const uint8_t> p = r.bytes(32);
    std::memcpy(h.prev.b, p.data(), 32);
    const std::span<const uint8_t> m = r.bytes(32);
    std::memcpy(h.merkle.b, m.data(), 32);
    h.time = r.u32le();
    h.bits = r.u32le();
    h.nonce = r.u32le();
}

Uint256 block_hash(const BlockHeader& h)
{
    const std::vector<uint8_t> s = header_serialize(h);
    return shake256_32(s.data(), s.size());
}

std::vector<uint8_t> block_serialize(const Block& b)
{
    Writer w;
    const std::vector<uint8_t> hb = header_serialize(b.header);
    w.bytes(hb.data(), hb.size());
    w.varuint(b.txs.size());
    for (const Tx& tx : b.txs) {
        const std::vector<uint8_t> s = tx_serialize(tx, true);
        w.bytes(s.data(), s.size());
    }
    return w.buf;
}

void block_deserialize(Block& b, Reader& r)
{
    header_deserialize(b.header, r);
    const uint64_t n = r.varuint();
    b.txs.resize(n);
    for (uint64_t i = 0; i < n; i++) tx_deserialize(b.txs[i], r, true);
}

/* ---- PoW: target / bits ---- */

// Compact (exp+man) → LE256. man occupies the top 3 bytes at offset (exp-3).
Uint256 target_from_bits(uint32_t bits)
{
    Uint256 t;
    const uint32_t n = bits >> 24;
    const uint32_t word = bits & 0x007FFFFF;
    if (n <= 3) {
        const uint32_t w = (n == 0) ? 0 : (word >> (8 * (3 - n)));
        t.b[0] = uint8_t(w);
        t.b[1] = uint8_t(w >> 8);
        t.b[2] = uint8_t(w >> 16);
    } else {
        const uint32_t nn = (n > 32) ? 32 : n; // guard: exponent byte <= 32
        t.b[nn - 3] = uint8_t(word);
        t.b[nn - 2] = uint8_t(word >> 8);
        t.b[nn - 1] = uint8_t(word >> 16);
    }
    return t;
}

// LE256 → compact. Round-trip is exact for compact-form targets (the ones
// target_from_bits produces: mantissa < 2^23, low bytes zero). The mantissa
// is the target's top 3 bytes; the exponent is clamped to [BITS_LO, BITS_HI].
uint32_t bits_from_target(const Uint256& t)
{
    if (t.is_zero()) return 0;
    int hi = -1;
    for (int i = 31; i >= 0; i--)
        if (t.b[i]) { hi = i; break; }
    const int nbytes = hi + 1;
    uint32_t exponent, mantissa;
    if (nbytes <= 3) {
        exponent = uint32_t(nbytes);
        const uint32_t v =
            uint32_t(t.b[0]) | (uint32_t(t.b[1]) << 8) | (uint32_t(t.b[2]) << 16);
        mantissa = v << (8 * (3 - nbytes));
    } else {
        exponent = uint32_t(nbytes);
        mantissa = uint32_t(t.b[hi - 2]) | (uint32_t(t.b[hi - 1]) << 8) |
                   (uint32_t(t.b[hi]) << 16);
    }
    mantissa &= 0x7FFFFF;
    const uint32_t elo = BITS_LO >> 24, ehi = BITS_HI >> 24;
    if (exponent < elo) exponent = elo;
    if (exponent > ehi) exponent = ehi;
    return (exponent << 24) | mantissa;
}

bool pow_ok(const Uint256& hash, uint32_t bits)
{
    return hash <= target_from_bits(bits);
}

Uint256 retarget(const Uint256& tgt, uint64_t span)
{
    // want = (RETARGET_INTERVAL-1) * TARGET_SPACING — a 2016-block window is
    // 2015 intervals (off-by-one fix). Time-warp guard: clamp span.
    const uint64_t want = uint64_t(RETARGET_INTERVAL - 1) * TARGET_SPACING;
    const uint64_t lo = want / 4, hi = want * 4;
    if (span < lo) span = lo;
    if (span > hi) span = hi;
    return tgt.mul_small(span).div_small(want);
}

/* ---- genesis ---- */

void genesis_keygen(uint8_t sk[SLHDSA_SK_SIZE], uint8_t pk[SLHDSA_PK_SIZE])
{
    const uint8_t zero[SLHDSA_SEED_SIZE] = {0};
    slhdsa_keygen(sk, pk, zero);
}

Tx genesis_coinbase(const uint8_t pk[SLHDSA_PK_SIZE])
{
    Tx tx;
    tx.version = 1;
    tx.locktime = 0;
    TxIn in;
    in.prev = OutPoint{}; // zero txid, vout 0 → null outpoint
    in.scriptSig.clear(); // coinbase carries no witness
    tx.vin.push_back(in);
    TxOut out;
    out.amount = subsidy(0); // 50 FLC
    Uint256 pk_u;
    std::memcpy(pk_u.b, pk, 32);
    out.scriptPubKey = ScriptP2PK(pk_u);
    tx.vout.push_back(out);
    return tx;
}

bool genesis_header(BlockHeader& out, const Tx& coinbase, uint32_t time,
                    uint32_t bits, uint64_t nonce_limit)
{
    out.version = 1;
    out.prev = Uint256();
    const std::vector<Uint256> leaves{txid(coinbase)};
    out.merkle = merkle_root(leaves);
    out.time = time;
    out.bits = bits;
    const Uint256 target = target_from_bits(bits);
    for (uint64_t nonce = 0; nonce < nonce_limit; nonce++) {
        out.nonce = uint32_t(nonce);
        if (block_hash(out) <= target) return true;
    }
    return false;
}

void genesis_sig(uint8_t sig[SLHDSA_SIG_SIZE], const uint8_t sk[SLHDSA_SK_SIZE],
                 const Uint256& txid)
{
    slhdsa_sign(sig, sk, txid.b, 32, nullptr);
}

/* ---- validate ---- */

bool validate_tx(const Tx& tx, utxo_get_fn get, void* ctx,
                 std::vector<OutPoint>& spent)
{
    uint64_t in_total = 0;
    for (size_t k = 0; k < tx.vin.size(); k++) {
        const TxIn& in = tx.vin[k];
        for (const OutPoint& s : spent)
            if (s.txid.equal(in.prev.txid) && s.vout == in.prev.vout)
                return false; // double-spend within the block
        TxOut out;
        if (!get(in.prev, out, ctx)) return false; // unspent / missing
        std::vector<std::vector<uint8_t>> stack;
        if (!EvalScript(in.scriptSig, out.scriptPubKey, tx, uint32_t(k), stack))
            return false; // the script did not validate
        in_total += out.amount;
        spent.push_back(in.prev);
    }
    uint64_t out_total = 0;
    for (const TxOut& o : tx.vout) out_total += o.amount;
    return out_total <= in_total;
}

bool validate_block(const Block& block, utxo_get_fn get, void* ctx)
{
    std::vector<Uint256> txids;
    txids.reserve(block.txs.size());
    for (const Tx& tx : block.txs) txids.push_back(txid(tx));
    if (merkle_root(txids) != block.header.merkle) return false;
    if (!pow_ok(block_hash(block.header), block.header.bits)) return false;
    if (block.txs.empty()) return false;
    const Tx& cb = block.txs[0];
    if (cb.vin.empty() || !cb.vin[0].prev.is_null() || !cb.vin[0].scriptSig.empty())
        return false; // tx[0] must be coinbase
    std::vector<OutPoint> spent;
    for (size_t i = 1; i < block.txs.size(); i++)
        if (!validate_tx(block.txs[i], get, ctx, spent)) return false;
    return true;
}

/* ---- node: utxo adapter + chain ---- */

/* ---- node state: the running node's singletons ---- */

UtxoSet g_utxo;
Chain g_chain;
Mempool g_mempool;
std::map<Uint256, Block> g_blocks;
std::set<Uint256> g_known;

std::vector<uint8_t> UtxoSet::serialize() const
{
    Writer w;
    w.varuint(map.size());
    for (const auto& kv : map) {
        const OutPoint& op = kv.first;
        const TxOut& out = kv.second;
        w.bytes(op.txid.b, 32);
        w.u32le(op.vout);
        w.u64le(out.amount);
        w.varuint(out.scriptPubKey.size());
        w.bytes(out.scriptPubKey.data(), out.scriptPubKey.size());
    }
    return w.buf;
}

bool UtxoSet::parse(const std::vector<uint8_t>& bytes)
{
    Reader r(bytes);
    map.clear();
    const uint64_t n = r.varuint();
    for (uint64_t i = 0; i < n; i++) {
        OutPoint op;
        const auto txid = r.bytes(32);
        std::memcpy(op.txid.b, txid.data(), 32);
        op.vout = r.u32le();
        TxOut out;
        out.amount = r.u64le();
        const uint64_t sl = r.varuint();
        const auto sp = r.bytes(sl);
        out.scriptPubKey.assign(sp.begin(), sp.end());
        map[op] = out;
    }
    return true;
}

std::vector<uint8_t> Chain::serialize() const
{
    Writer w;
    w.u64le(height);
    w.bytes(tip.b, 32);
    w.varuint(times.size());
    for (const uint32_t t : times) w.u32le(t);
    return w.buf;
}

bool Chain::parse(const std::vector<uint8_t>& bytes)
{
    Reader r(bytes);
    height = r.u64le();
    const auto t = r.bytes(32);
    std::memcpy(tip.b, t.data(), 32);
    times.clear();
    const uint64_t n = r.varuint();
    for (uint64_t i = 0; i < n; i++) times.push_back(r.u32le());
    return true;
}

bool utxo_as_get(const OutPoint& op, TxOut& out, void* ctx)
{
    auto* set = static_cast<UtxoSet*>(ctx);
    return set->get(op, out);
}

bool Chain::connect(const Block& block, const Uint256& expected_prev, UtxoSet& utxo)
{
    if (!block.header.prev.equal(expected_prev)) return false; // link
    if (!validate_block(block, utxo_as_get, &utxo)) return false;

    // apply: spends del, outputs put (coinbase = outputs only, no spends).
    // record each touched outpoint's prior state FIRST (first touch wins) so
    // disconnect can restore it — this covers intra-block spends, overwrites
    // and the coinbase re-create.
    std::vector<ChainUndo> blk_undo;
    const auto record = [&blk_undo, &utxo](const OutPoint& op) {
        for (const ChainUndo& e : blk_undo)
            if (e.op == op) return;
        TxOut o;
        const bool present = utxo.get(op, o);
        blk_undo.push_back(ChainUndo{op, present, o});
    };
    for (size_t i = 0; i < block.txs.size(); i++) {
        const Tx& tx = block.txs[i];
        const Uint256 id = txid(tx);
        if (i > 0)
            for (const TxIn& in : tx.vin) { record(in.prev); utxo.del(in.prev); }
        for (size_t k = 0; k < tx.vout.size(); k++) {
            record(OutPoint{id, uint32_t(k)});
            utxo.put(OutPoint{id, uint32_t(k)}, tx.vout[k]);
        }
    }
    undo.push_back(std::move(blk_undo));

    tip = block_hash(block.header);
    height++;
    push_time(block.header.time);
    return true;
}

uint32_t Chain::mtp() const
{
    if (times.empty()) return 0;
    std::vector<uint32_t> s = times;
    std::sort(s.begin(), s.end());
    return s[s.size() / 2];
}

void Chain::push_time(uint32_t t)
{
    times.push_back(t);
    if (times.size() > TIME_RING) times.erase(times.begin());
}

void Chain::pop_time()
{
    if (!times.empty()) times.pop_back();
}

bool Chain::disconnect(const Block& block, UtxoSet& utxo)
{
    if (undo.empty()) return false;
    if (!tip.equal(block_hash(block.header))) return false; // must be the tip
    // restore the tip block's prior states: put back what was there, remove
    // what the block added.
    for (const ChainUndo& e : undo.back()) {
        if (e.present) utxo.put(e.op, e.out);
        else utxo.del(e.op);
    }
    undo.pop_back();
    tip = block.header.prev;
    if (height > 0) height--;
    pop_time();
    return true;
}

bool Chain::disconnect_to(uint64_t height, const std::map<Uint256, Block>& blocks,
                          UtxoSet& utxo)
{
    while (this->height > height) {
        auto it = blocks.find(tip);
        if (it == blocks.end()) return false;
        if (!disconnect(it->second, utxo)) return false;
    }
    return true;
}

/* ---- best-chain reorg ---- */

namespace {
// Walk a chain from `tip` down to genesis via header.prev, collecting hashes
// (tip first, genesis last). The blocks must be in `blocks`.
std::vector<Uint256> chain_to_genesis(const Uint256& tip,
                                      const std::map<Uint256, Block>& blocks)
{
    std::vector<Uint256> chain;
    Uint256 cur = tip;
    while (!cur.is_zero()) {
        auto it = blocks.find(cur);
        if (it == blocks.end()) break;
        chain.push_back(cur);
        cur = it->second.header.prev;
    }
    return chain;
}

// The tip of the longest chain in `blocks`. Each block has one parent, so the
// longest chain is the longest root-to-leaf path; a block is a tip when no
// block lists it as its prev.
Uint256 best_tip(const std::map<Uint256, Block>& blocks)
{
    std::set<Uint256> has_child;
    for (const auto& kv : blocks) has_child.insert(kv.second.header.prev);
    Uint256 best;
    size_t best_len = 0;
    for (const auto& kv : blocks) {
        if (has_child.count(kv.first)) continue;   // not a tip
        const std::vector<Uint256> ch = chain_to_genesis(kv.first, blocks);
        if (ch.size() > best_len) { best_len = ch.size(); best = kv.first; }
    }
    return best;
}
} // namespace

bool ReorgToBestChain(UtxoSet& utxo)
{
    const Uint256 best = best_tip(g_blocks);
    if (best.is_zero() || best.equal(g_chain.tip)) return false;  // already best
    auto a = chain_to_genesis(g_chain.tip, g_blocks);   // active tip -> genesis
    auto b = chain_to_genesis(best, g_blocks);          // best tip -> genesis
    if (a.empty() || b.empty()) return false;
    std::reverse(a.begin(), a.end());                   // genesis -> tip
    std::reverse(b.begin(), b.end());
    size_t fork = 0;
    while (fork < a.size() && fork < b.size() && a[fork].equal(b[fork])) fork++;
    if (fork == 0) return false;                        // disjoint chains — skip
    // the fork block a[fork-1] sits at height `fork` (genesis connects to height 1).
    if (!g_chain.disconnect_to(fork, g_blocks, utxo)) return false;
    for (size_t i = fork; i < b.size(); i++) {
        const Block& blk = g_blocks.at(b[i]);
        if (!g_chain.connect(blk, blk.header.prev, utxo)) return false;
    }
    return true;
}

/* ---- mempool ---- */

bool Mempool::add(const Tx& tx, UtxoSet& utxo)
{
    if (contains(txid(tx))) return false; // duplicate txid
    // double-spend ledger = outpoints spent by pool txs
    std::vector<OutPoint> spent;
    for (const Tx& p : pool)
        for (const TxIn& in : p.vin) spent.push_back(in.prev);
    if (!validate_tx(tx, utxo_as_get, &utxo, spent)) return false;
    pool.push_back(tx);
    return true;
}

bool Mempool::contains(const Uint256& id) const
{
    for (const Tx& p : pool)
        if (txid(p).equal(id)) return true;
    return false;
}

bool Mempool::remove(const Uint256& id)
{
    for (auto it = pool.begin(); it != pool.end(); ++it)
        if (txid(*it).equal(id)) { pool.erase(it); return true; }
    return false;
}

void Mempool::clear() { pool.clear(); }

std::vector<uint8_t> Mempool::serialize() const
{
    Writer w;
    w.varuint(pool.size());
    for (const Tx& tx : pool) {
        const std::vector<uint8_t> s = tx_serialize(tx, true);
        w.bytes(s.data(), s.size());
    }
    return w.buf;
}

bool Mempool::parse(const std::vector<uint8_t>& bytes)
{
    Reader r(bytes);
    const uint64_t n = r.varuint();
    pool.clear();
    pool.resize(n);
    for (uint64_t i = 0; i < n; i++) tx_deserialize(pool[i], r, true);
    return true;
}