// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// test_db — persistence: UtxoSet/Chain serialize roundtrips, the node-state
// blob, and NodeStore (the node globals survive a save → wipe → load cycle
// through LevelDB: utxo via ChainState, addrman via CAddrDB).

#include "db.h"
#include "main.h"
#include "net.h"    // CAddress / AddrMan (CAddrDB roundtrip)
#include "wallet.h" // CWallet / g_wallet (NodeStore persists the wallet)
#include "script.h" // ScriptP2PK (TxOut.scriptPubKey)

#include <cstdio>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

#ifdef FLOWCOIN_HAVE_LEVELDB
#include "leveldb/db.h"
#endif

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
    // UtxoSet serialize/parse roundtrip
    {
        UtxoSet u;
        OutPoint op;
        for (int i = 0; i < 32; i++) op.txid.b[i] = uint8_t(i + 1);
        op.vout = 2;
        Uint256 pk;
        for (int i = 0; i < 32; i++) pk.b[i] = uint8_t(0x30 + i);
        TxOut out;
        out.amount = 123456;
        out.scriptPubKey = ScriptP2PK(pk);
        u.put(op, out);
        OutPoint op2;
        for (int i = 0; i < 32; i++) op2.txid.b[i] = uint8_t(0x50 + i);
        op2.vout = 0;
        TxOut out2;
        out2.amount = 7;
        out2.scriptPubKey = out.scriptPubKey;
        u.put(op2, out2);
        const std::vector<uint8_t> bytes = u.serialize();
        UtxoSet v;
        check(v.parse(bytes), "UtxoSet parse");
        TxOut got;
        check(v.size() == 2 && v.get(op, got) && got.amount == 123456 &&
                  got.scriptPubKey == out.scriptPubKey &&
                  v.get(op2, got) && got.amount == 7,
              "UtxoSet roundtrip");
    }
    // Chain serialize/parse roundtrip
    {
        Chain c;
        c.height = 42;
        for (int i = 0; i < 32; i++) c.tip.b[i] = uint8_t(0xA0 + i);
        c.push_time(100);
        c.push_time(200);
        c.push_time(300);
        const std::vector<uint8_t> bytes = c.serialize();
        Chain d;
        check(d.parse(bytes), "Chain parse");
        check(d.height == 42 && d.tip.equal(c.tip) && d.times == c.times,
              "Chain roundtrip");
    }
    // SaveNodeState / LoadNodeState (globals survive save → clear → load)
    {
        const std::string path = "/tmp/flc_db_test.dat";
        g_utxo.map.clear();
        g_chain = Chain{};
        g_mempool.clear();
        g_blocks.clear();
        g_known.clear();
        uint8_t gsk[SLHDSA_SK_SIZE], gpk[SLHDSA_PK_SIZE];
        genesis_keygen(gsk, gpk);
        Tx gcb = genesis_coinbase(gpk);
        const Uint256 gcb_id = txid(gcb);
        g_utxo.put(OutPoint{gcb_id, 0}, gcb.vout[0]);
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
        g_mempool.add(tx, g_utxo);
        Block blk;
        blk.header.version = 1;
        blk.header.prev = Uint256();
        blk.header.time = GENESIS_TIME + 600;
        blk.header.bits = 0x1F00FFFFu;
        blk.header.merkle = merkle_root({gcb_id, txid(tx)});
        const Uint256 target = target_from_bits(blk.header.bits);
        for (uint64_t nn = 0; nn < (1ull << 20); nn++) {
            blk.header.nonce = uint32_t(nn);
            if (block_hash(blk.header) <= target) break;
        }
        blk.txs.push_back(gcb);
        blk.txs.push_back(tx);
        g_blocks[block_hash(blk.header)] = blk;
        g_chain.height = 1;
        g_chain.tip = block_hash(blk.header);
        g_chain.push_time(GENESIS_TIME + 600);
        g_known.insert(gcb_id);
        g_known.insert(txid(tx));
        g_known.insert(block_hash(blk.header));

        const uint64_t height = g_chain.height;
        const Uint256 tip = g_chain.tip;
        const size_t mp_n = g_mempool.size();
        const size_t blk_n = g_blocks.size();
        const size_t kn_n = g_known.size();

        check(SaveNodeState(path), "SaveNodeState");
        g_utxo.map.clear();
        g_chain = Chain{};
        g_mempool.clear();
        g_blocks.clear();
        g_known.clear();
        check(g_utxo.empty() && g_chain.height == 0 && g_mempool.empty() &&
                  g_blocks.empty() && g_known.empty(),
              "globals wiped");
        check(LoadNodeState(path), "LoadNodeState");
        check(g_chain.height == height && g_chain.tip.equal(tip),
              "chain restored");
        check(g_mempool.size() == mp_n && g_mempool.contains(txid(tx)),
              "mempool restored");
        check(g_blocks.size() == blk_n &&
                  g_blocks.count(block_hash(blk.header)) == 1,
              "blocks restored");
        check(g_known.size() == kn_n && g_known.count(gcb_id) == 1,
              "known restored");
        // the blob carries no utxo any more — ChainState (LevelDB) does.
        check(g_utxo.empty(), "blob carries no utxo (ChainState does)");
        std::remove(path.c_str());
    }

    // LevelDB smoke: the vendored backend opens / writes / reads.
#ifdef FLOWCOIN_HAVE_LEVELDB
    {
        leveldb::Options opts;
        opts.create_if_missing = true;
        const std::string lpath = "/tmp/flc_leveldb_smoke";
        leveldb::DB* db = nullptr;
        leveldb::Status s = leveldb::DB::Open(opts, lpath, &db);
        check(s.ok(), "leveldb open");
        if (s.ok()) {
            check(db->Put(leveldb::WriteOptions(), "k", "v").ok(), "leveldb put");
            std::string v;
            s = db->Get(leveldb::ReadOptions(), "k", &v);
            check(s.ok() && v == "v", "leveldb get");
            delete db;
        }
    }
#endif

    // CDB (LevelDB-backed key-value store): open/put/get/erase/exists/iterate.
#ifdef FLOWCOIN_HAVE_LEVELDB
    {
        const std::string cpath = "/tmp/flc_cdb_smoke";
        std::filesystem::remove_all(cpath);            // fresh
        CDB db;
        check(db.Open(cpath), "CDB open");
        if (db.IsOpen()) {
            check(db.Put("a", "1") && db.Put("b", "2"), "CDB put");
            std::string v;
            check(db.Get("a", v) && v == "1", "CDB get");
            check(db.Exists("b") && !db.Exists("zzz"), "CDB exists");
            check(db.Erase("a") && !db.Exists("a"), "CDB erase");
            auto it = db.Begin();                      // only "b" remains
            check(it.Valid() && it.Key() == "b" && it.Value() == "2", "CDB iterate");
            it.Next();
            check(!it.Valid(), "CDB iterate end");
            db.Close();
            std::filesystem::remove_all(cpath);
        }
    }
#endif

    // CTxDB: block-index + tx-index roundtrip over LevelDB.
#ifdef FLOWCOIN_HAVE_LEVELDB
    {
        const std::string cpath = "/tmp/flc_ctxdb_test";
        std::filesystem::remove_all(cpath);
        CTxDB txdb;
        check(txdb.Open(cpath), "CTxDB open");
        if (txdb.IsOpen()) {
            Uint256 bh;
            for (int i = 0; i < 32; i++) bh.b[i] = uint8_t(0xB0 + i);
            CDiskBlockIndex bi;
            bi.header.version = 1;
            bi.header.time = 12345;
            bi.header.bits = 0x1F00FFFF;
            bi.height = 7;
            for (int i = 0; i < 32; i++) bi.hashNext.b[i] = uint8_t(0xC0 + i);
            check(txdb.WriteBlockIndex(bh, bi), "CTxDB writeBlockIndex");
            CDiskBlockIndex got;
            check(txdb.ReadBlockIndex(bh, got) && got.height == 7 &&
                      got.header.version == 1 && got.header.time == 12345 &&
                      got.hashNext.equal(bi.hashNext),
                  "CTxDB block-index roundtrip");
            Uint256 txid;
            for (int i = 0; i < 32; i++) txid.b[i] = uint8_t(0xD0 + i);
            CDiskTxPos pos;
            pos.hashBlock = bh;
            pos.vout = 3;
            check(txdb.AddTxIndex(txid, pos), "CTxDB addTxIndex");
            check(txdb.ContainsTx(txid) && !txdb.ContainsTx(Uint256()), "CTxDB containsTx");
            CTxIndex ti;
            check(txdb.ReadTxIndex(txid, ti) && ti.pos.hashBlock.equal(bh) &&
                      ti.pos.vout == 3,
                  "CTxDB tx-index roundtrip");
            check(txdb.EraseBlockIndex(bh) && !txdb.ReadBlockIndex(bh, got),
                  "CTxDB eraseBlockIndex");
            std::filesystem::remove_all(cpath);
        }
    }
#endif

    // CAddrDB: addrman roundtrip over LevelDB.
#ifdef FLOWCOIN_HAVE_LEVELDB
    {
        const std::string cpath = "/tmp/flc_caddrdb_test";
        std::filesystem::remove_all(cpath);
        CAddrDB adb;
        check(adb.Open(cpath), "CAddrDB open");
        if (adb.IsOpen()) {
            const CAddress a1{0x0100007F, 8333};   // 127.0.0.1:8333
            const CAddress a2{0x0200007F, 8334};
            check(adb.WriteAddress(a1) && adb.WriteAddress(a2), "CAddrDB writeAddress");
            AddrMan am;
            check(adb.LoadAddresses(am), "CAddrDB loadAddresses");
            check(am.Size() == 2, "CAddrDB addrman size");
            bool found1 = false, found2 = false;
            for (const CAddress& a : am.All()) {
                if (a.ip == a1.ip && a.port == a1.port) found1 = true;
                if (a.ip == a2.ip && a.port == a2.port) found2 = true;
            }
            check(found1 && found2, "CAddrDB addresses restored");
            std::filesystem::remove_all(cpath);
        }
    }
#endif

    // ChainState: utxo-on-LevelDB roundtrip (bitcoin-style chainstate).
#ifdef FLOWCOIN_HAVE_LEVELDB
    {
        const std::string cpath = "/tmp/flc_chainstate_test";
        std::filesystem::remove_all(cpath);
        ChainState cs;
        check(cs.Open(cpath), "ChainState open");
        if (cs.IsOpen()) {
            OutPoint op;
            for (int i = 0; i < 32; i++) op.txid.b[i] = uint8_t(0xE0 + i);
            op.vout = 1;
            Uint256 pk;
            for (int i = 0; i < 32; i++) pk.b[i] = uint8_t(0x30 + i);
            TxOut out;
            out.amount = 5000000000;
            out.scriptPubKey = ScriptP2PK(pk);
            check(cs.Put(op, out), "ChainState put");
            check(cs.Exists(op) && cs.Size() == 1, "ChainState exists/size");
            TxOut got;
            check(cs.Get(op, got) && got.amount == 5000000000 &&
                      got.scriptPubKey == out.scriptPubKey,
                  "ChainState roundtrip");
            check(cs.Erase(op) && !cs.Exists(op) && cs.Size() == 0, "ChainState erase");
            std::filesystem::remove_all(cpath);
        }
    }
#endif

    // NodeStore: the node's LevelDB persistence — utxo via ChainState,
    // addrman via CAddrDB, chain/mempool/blocks/known via the blob. The node
    // globals survive a save → wipe → load cycle.
#ifdef FLOWCOIN_HAVE_LEVELDB
    {
        const std::string dir = "/tmp/flc_nodestore_test";
        std::filesystem::remove_all(dir);
        // populate the node globals
        g_utxo.map.clear();
        g_chain = Chain{};
        g_mempool.clear();
        g_blocks.clear();
        g_known.clear();
        Addresses().Clear();
        g_wallet.Clear();
        uint8_t gsk[SLHDSA_SK_SIZE], gpk[SLHDSA_PK_SIZE];
        genesis_keygen(gsk, gpk);
        WalletKey gk;
        std::memcpy(gk.pk.b, gpk, 32);
        gk.sk.assign(gsk, gsk + SLHDSA_SK_SIZE);
        g_wallet.AddKey(gk);
        const Uint256 wallet_pk = gk.pk;
        const std::string waddr = address_p2pkh(wallet_pk);
        g_wallet.SetLabel(waddr, "test-label");
        Tx gcb = genesis_coinbase(gpk);
        const Uint256 gcb_id = txid(gcb);
        g_wallet.history.push_back(TxHistory{gcb_id, 42, 12345});
        g_utxo.put(OutPoint{gcb_id, 0}, gcb.vout[0]);
        g_chain.height = 3;
        for (int i = 0; i < 32; i++) g_chain.tip.b[i] = uint8_t(0xA0 + i);
        g_known.insert(gcb_id);
        const CAddress a{0x0300007F, 8333};
        Addresses().AddAddress(a);
        const size_t utxo_n = g_utxo.size();
        const uint64_t height = g_chain.height;
        const Uint256 tip = g_chain.tip;

        {
            NodeStore ns;
            check(ns.Open(dir), "NodeStore open");
            check(ns.Save(), "NodeStore save");
        }
        // wipe everything
        g_utxo.map.clear();
        g_chain = Chain{};
        g_mempool.clear();
        g_blocks.clear();
        g_known.clear();
        Addresses().Clear();
        g_wallet.Clear();
        check(g_utxo.empty() && g_chain.height == 0 && Addresses().Size() == 0 &&
                  g_wallet.Size() == 0,
              "globals wiped");
        {
            NodeStore ns;
            check(ns.Open(dir), "NodeStore reopen");
            check(ns.Load(), "NodeStore load");
        }
        check(g_utxo.size() == utxo_n, "utxo restored via ChainState");
        TxOut got;
        check(g_utxo.get(OutPoint{gcb_id, 0}, got) &&
                  got.amount == gcb.vout[0].amount,
              "utxo entry restored");
        check(g_chain.height == height && g_chain.tip.equal(tip),
              "chain restored via blob");
        check(g_known.count(gcb_id) == 1, "known restored");
        check(Addresses().Size() == 1 && Addresses().All()[0].ip == a.ip &&
                  Addresses().All()[0].port == a.port,
              "addrman restored via CAddrDB");
        check(g_wallet.Size() == 1 && g_wallet.HasAddress(wallet_pk),
              "wallet restored via CWalletDB");
        check(g_wallet.GetLabel(waddr) == "test-label",
              "wallet label restored via CWalletDB");
        check(g_wallet.history.size() == 1 && g_wallet.history[0].txid.equal(gcb_id) &&
                  g_wallet.history[0].amount == 42,
              "wallet history restored via CWalletDB");
        std::filesystem::remove_all(dir);
    }
#endif

    if (failures == 0) std::printf("test_db: ok\n");
    return failures != 0;
}