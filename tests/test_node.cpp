// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// test_node — UTXO set (put/get/del/size, utxo_as_get bridge) + chain
// (connect link/validate/apply, height, tip, MTP). The utxo set / chain live
// in main (ledger + consensus + node live together; no separate node file).

#include "main.h"
#include "script.h"

#include <cstdio>
#include <cstring>

static int failures = 0;

static void check(bool ok, const char* what)
{
    if (!ok) {
        std::printf("FAIL: %s\n", what);
        failures++;
    }
}

int main()
{
    /* ---- utxo set ---- */
    UtxoSet utxo;
    OutPoint op1, op2, missing;
    for (int i = 0; i < 32; i++) op1.txid.b[i] = uint8_t(i + 1);
    op1.vout = 0;
    for (int i = 0; i < 32; i++) op2.txid.b[i] = uint8_t(0x40 + i);
    op2.vout = 3;
    missing.vout = 99;
    Uint256 pk1, pk2;
    for (int i = 0; i < 32; i++) pk1.b[i] = uint8_t(i);
    for (int i = 0; i < 32; i++) pk2.b[i] = uint8_t(0x10 + i);
    TxOut o1, o2;
    o1.amount = 50 * COIN;
    o1.scriptPubKey = ScriptP2PK(pk1);
    o2.amount = COIN;
    o2.scriptPubKey = ScriptP2PK(pk2);

    check(utxo.empty(), "utxo empty");
    utxo.put(op1, o1);
    utxo.put(op2, o2);
    check(utxo.size() == 2, "utxo size 2");
    TxOut got;
    check(utxo.get(op1, got) && got.amount == 50 * COIN &&
              got.scriptPubKey == o1.scriptPubKey,
          "utxo get op1");
    check(utxo.get(op2, got) && got.amount == COIN, "utxo get op2");
    check(!utxo.get(missing, got), "utxo get missing");
    check(utxo.del(op1) && utxo.size() == 1, "utxo del op1");
    check(!utxo.get(op1, got), "utxo op1 gone");
    check(!utxo.del(op1), "utxo del again false");
    check(utxo_as_get(op2, got, &utxo) && got.amount == COIN, "utxo_as_get bridge");
    TxOut o1b = o1;
    o1b.amount = 7;
    utxo.put(op2, o1b);
    check(utxo.get(op2, got) && got.amount == 7 && utxo.size() == 1,
          "utxo put overwrite");

    /* ---- chain ---- */
    // Genesis coinbase into the utxo, then a block spending it.
    uint8_t gsk[SLHDSA_SK_SIZE], gpk[SLHDSA_PK_SIZE];
    genesis_keygen(gsk, gpk);
    Tx gcb = genesis_coinbase(gpk);
    const Uint256 gcb_id = txid(gcb);
    utxo.put(OutPoint{gcb_id, 0}, gcb.vout[0]);

    Tx tx;
    tx.version = 1;
    tx.locktime = 0;
    TxIn in;
    in.prev.txid = gcb_id;
    in.prev.vout = 0;
    tx.vin.push_back(in);
    TxOut out;
    out.amount = INITIAL_REWARD;
    Uint256 gpk_u;
    std::memcpy(gpk_u.b, gpk, 32);
    out.scriptPubKey = ScriptP2PK(gpk_u);
    tx.vout.push_back(out);
    const Uint256 sh = sighash(tx, 0, 0);
    std::vector<uint8_t> sig(SLHDSA_SIG_SIZE);
    slhdsa_sign(sig.data(), gsk, sh.b, 32, nullptr);
    CScript scriptSig;
    PushScript(scriptSig, sig.data(), sig.size());
    tx.vin[0].scriptSig = scriptSig;

    Chain chain;
    Block blk;
    blk.header.version = 1;
    blk.header.prev = Uint256(); // genesis prev = zero
    blk.header.time = GENESIS_TIME + 600;
    blk.header.bits = 0x1F00FFFFu;
    blk.header.merkle = merkle_root({gcb_id, txid(tx)});
    const Uint256 target = target_from_bits(blk.header.bits);
    bool solved = false;
    for (uint64_t n = 0; n < (1ull << 20); n++) {
        blk.header.nonce = uint32_t(n);
        if (block_hash(blk.header) <= target) { solved = true; break; }
    }
    check(solved, "chain test block solved");
    blk.txs.push_back(gcb);
    blk.txs.push_back(tx);

    Uint256 wrong_prev;
    wrong_prev.b[0] = 0xFF;
    check(!chain.connect(blk, wrong_prev, utxo), "chain: wrong prev rejected");

    check(chain.connect(blk, Uint256(), utxo), "chain: connect ok");
    check(chain.height == 1, "chain: height 1");
    check(chain.tip == block_hash(blk.header), "chain: tip = block_hash");
    check(!utxo.get(OutPoint{gcb_id, 0}, got), "chain: spent outpoint gone");
    check(utxo.get(OutPoint{txid(tx), 0}, got) && got.amount == INITIAL_REWARD,
          "chain: tx output added");

    // MTP: median of the time ring.
    chain.push_time(100);
    chain.push_time(200);
    chain.push_time(300);
    check(chain.mtp() != 0, "chain: mtp nonzero");

    /* ---- reorg: disconnect reverses connect ---- */
    {
        Chain rchain;
        UtxoSet r_utxo;
        uint8_t gsk[SLHDSA_SK_SIZE], gpk[SLHDSA_PK_SIZE];
        genesis_keygen(gsk, gpk);
        Tx gcb = genesis_coinbase(gpk);
        const Uint256 gcb_id = txid(gcb);
        r_utxo.put(OutPoint{gcb_id, 0}, gcb.vout[0]);

        Tx tx;
        tx.version = 1;
        tx.locktime = 0;
        TxIn in;
        in.prev.txid = gcb_id;
        in.prev.vout = 0;
        tx.vin.push_back(in);
        TxOut out;
        out.amount = INITIAL_REWARD;
        Uint256 gpk_u;
        std::memcpy(gpk_u.b, gpk, 32);
        out.scriptPubKey = ScriptP2PK(gpk_u);
        tx.vout.push_back(out);
        const Uint256 sh = sighash(tx, 0, 0);
        std::vector<uint8_t> sig(SLHDSA_SIG_SIZE);
        slhdsa_sign(sig.data(), gsk, sh.b, 32, nullptr);
        CScript scriptSig;
        PushScript(scriptSig, sig.data(), sig.size());
        tx.vin[0].scriptSig = scriptSig;

        Block blk;
        blk.header.version = 1;
        blk.header.prev = Uint256();
        blk.header.time = GENESIS_TIME + 600;
        blk.header.bits = 0x1F00FFFFu;
        blk.header.merkle = merkle_root({gcb_id, txid(tx)});
        const Uint256 target = target_from_bits(blk.header.bits);
        bool solved = false;
        for (uint64_t n = 0; n < (1ull << 20); n++) {
            blk.header.nonce = uint32_t(n);
            if (block_hash(blk.header) <= target) { solved = true; break; }
        }
        check(solved, "reorg: test block solved");
        blk.txs.push_back(gcb);
        blk.txs.push_back(tx);

        const size_t utxo_n = r_utxo.size();
        check(rchain.connect(blk, Uint256(), r_utxo), "reorg: connect ok");
        check(rchain.height == 1, "reorg: height 1");
        TxOut got;
        check(!r_utxo.get(OutPoint{gcb_id, 0}, got), "reorg: gcb spent");
        check(r_utxo.get(OutPoint{txid(tx), 0}, got), "reorg: tx output created");

        check(rchain.disconnect(blk, r_utxo), "reorg: disconnect ok");
        check(rchain.height == 0, "reorg: height 0");
        check(rchain.tip.is_zero(), "reorg: tip zero");
        check(r_utxo.get(OutPoint{gcb_id, 0}, got) &&
                  got.amount == gcb.vout[0].amount,
              "reorg: gcb restored");
        check(!r_utxo.get(OutPoint{txid(tx), 0}, got), "reorg: tx output removed");
        check(r_utxo.size() == utxo_n, "reorg: utxo size restored");
    }

    /* ---- best-chain reorg: a competing longer chain wins ---- */
    {
        // a PoW-solved coinbase block (prev, time, height, output pk)
        auto mk = [](const Uint256& prev, uint32_t time, uint64_t height,
                     const Uint256& pk) {
            Block blk;
            blk.header.version = 1;
            blk.header.prev = prev;
            blk.header.time = time;
            blk.header.bits = 0x1F00FFFFu;
            Tx cb;
            cb.version = 1;
            cb.locktime = uint32_t(height);
            TxIn in;
            in.prev = OutPoint{};
            in.scriptSig.clear();
            cb.vin.push_back(in);
            TxOut out;
            out.amount = subsidy(height);
            out.scriptPubKey = ScriptP2PK(pk);
            cb.vout.push_back(out);
            blk.header.merkle = merkle_root({txid(cb)});
            blk.txs.push_back(cb);
            const Uint256 target = target_from_bits(blk.header.bits);
            for (uint64_t nn = 0; nn < (1ull << 20); nn++) {
                blk.header.nonce = uint32_t(nn);
                if (block_hash(blk.header) <= target) break;
            }
            return blk;
        };
        uint8_t gsk[SLHDSA_SK_SIZE], gpk[SLHDSA_PK_SIZE];
        genesis_keygen(gsk, gpk);
        Uint256 gpk_u;
        std::memcpy(gpk_u.b, gpk, 32);

        g_chain = Chain{};
        g_utxo.map.clear();
        g_blocks.clear();
        g_mempool.clear();
        g_known.clear();

        // chain A = genesis, b1, b2 ; chain B = genesis, b1, b2p, b3 (a fork at b1)
        const Block genesis = mk(Uint256(), GENESIS_TIME, 0, gpk_u);
        const Block b1 = mk(block_hash(genesis.header), GENESIS_TIME + 600, 1, gpk_u);
        const Block b2 = mk(block_hash(b1.header), GENESIS_TIME + 1200, 2, gpk_u);
        const Block b2p = mk(block_hash(b1.header), GENESIS_TIME + 1300, 2, gpk_u);
        const Block b3 = mk(block_hash(b2p.header), GENESIS_TIME + 1800, 3, gpk_u);

        g_blocks[block_hash(genesis.header)] = genesis;
        g_blocks[block_hash(b1.header)] = b1;
        g_blocks[block_hash(b2.header)] = b2;
        g_blocks[block_hash(b2p.header)] = b2p;
        g_blocks[block_hash(b3.header)] = b3;

        // the active chain is A (genesis, b1, b2)
        check(g_chain.connect(genesis, Uint256(), g_utxo), "bc-reorg: connect genesis");
        check(g_chain.connect(b1, block_hash(genesis.header), g_utxo), "bc-reorg: connect b1");
        check(g_chain.connect(b2, block_hash(b1.header), g_utxo), "bc-reorg: connect b2");
        check(g_chain.height == 3, "bc-reorg: active height 3 (chain A)");

        // reorg to the best chain — B is longer (genesis, b1, b2p, b3)
        check(ReorgToBestChain(g_utxo), "bc-reorg: reorg happened");
        check(g_chain.height == 4, "bc-reorg: height 4 (chain B)");
        check(g_chain.tip.equal(block_hash(b3.header)), "bc-reorg: tip = b3");
        check(g_utxo.size() == 4, "bc-reorg: utxo = 4 coinbase outputs");
    }

    /* ---- mempool ---- */
    {
        UtxoSet mutxo;
        OutPoint mop;
        for (int i = 0; i < 32; i++) mop.txid.b[i] = uint8_t(0xA0 + i);
        mop.vout = 0;
        TxOut mout;
        mout.amount = INITIAL_REWARD;
        mout.scriptPubKey = ScriptP2PK(gpk_u);
        mutxo.put(mop, mout);

        Tx mtx;
        mtx.version = 1;
        mtx.locktime = 0;
        TxIn min;
        min.prev = mop;
        mtx.vin.push_back(min);
        TxOut mo;
        mo.amount = INITIAL_REWARD;
        mo.scriptPubKey = ScriptP2PK(gpk_u);
        mtx.vout.push_back(mo);
        const Uint256 msh = sighash(mtx, 0, 0);
        std::vector<uint8_t> msig(SLHDSA_SIG_SIZE);
        slhdsa_sign(msig.data(), gsk, msh.b, 32, nullptr);
        CScript mscriptSig;
        PushScript(mscriptSig, msig.data(), msig.size());
        mtx.vin[0].scriptSig = mscriptSig;

        Mempool mp;
        check(mp.empty(), "mempool empty");
        check(mp.add(mtx, mutxo), "mempool add valid tx");
        check(mp.size() == 1 && mp.contains(txid(mtx)), "mempool size + contains");

        // double-spend: a different tx spending the same outpoint → reject
        Tx mtx2 = mtx;
        mtx2.vout[0].amount = INITIAL_REWARD - 1;
        const Uint256 sh2 = sighash(mtx2, 0, 0);
        std::vector<uint8_t> msig2(SLHDSA_SIG_SIZE);
        slhdsa_sign(msig2.data(), gsk, sh2.b, 32, nullptr);
        CScript mscriptSig2;
        PushScript(mscriptSig2, msig2.data(), msig2.size());
        mtx2.vin[0].scriptSig = mscriptSig2;
        check(!mp.add(mtx2, mutxo), "mempool double-spend rejected");

        // pool storage: serialize → parse
        const std::vector<uint8_t> bytes = mp.serialize();
        Mempool mp2;
        check(mp2.parse(bytes), "mempool parse");
        check(mp2.size() == 1 && mp2.contains(txid(mtx)), "mempool serialize roundtrip");

        // remove + clear
        check(mp.remove(txid(mtx)), "mempool remove");
        check(mp.empty(), "mempool empty after remove");
        mp.add(mtx, mutxo);
        mp.clear();
        check(mp.empty(), "mempool clear");
    }

    if (failures == 0) std::printf("test_node: ok\n");
    return failures != 0;
}