// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// test_net — P2P message layer: header / inv / message framing roundtrips.

#include "net.h"
#include "main.h"
#include "script.h"   // ScriptP2PK / PushScript (tx dispatch tests)

#include <chrono>
#include <cstdio>
#include <cstring>
#include <poll.h>
#include <string>
#include <thread>
#include <vector>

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
    // header roundtrip
    MessageHeader h;
    std::memcpy(h.magic, MESSAGE_START, 4);
    std::memset(h.command, 0, MESSAGE_COMMAND_SIZE);
    std::memcpy(h.command, "verack", 6);
    h.length = 42;
    const std::vector<uint8_t> hs = header_serialize(h);
    check(hs.size() == 20, "header = 20 B");
    MessageHeader h2;
    Reader r(hs);
    check(header_parse(h2, r), "header parse");
    check(h2.length == 42 && std::memcmp(h2.magic, MESSAGE_START, 4) == 0 &&
              std::string(h2.command, 6) == "verack",
          "header roundtrip");

    // inv roundtrip
    CInv inv{INV_TX, {}};
    for (int i = 0; i < 32; i++) inv.hash.b[i] = uint8_t(i * 5 + 1);
    const std::vector<uint8_t> is = inv_serialize(inv);
    check(is.size() == 36, "inv = 36 B");
    CInv inv2;
    Reader r2(is);
    check(inv_parse(inv2, r2), "inv parse");
    check(inv2.type == INV_TX && inv2.hash == inv.hash, "inv roundtrip");

    // message roundtrip (inv payload)
    Message m;
    m.command = "inv";
    m.payload = inv_serialize(inv);
    const std::vector<uint8_t> ms = message_serialize(m);
    check(ms.size() == 20 + m.payload.size(), "message = header + payload");
    Message m2;
    Reader r3(ms);
    check(message_parse(m2, r3), "message parse");
    check(m2.command == "inv" && m2.payload == m.payload, "message roundtrip");

    // bad magic rejected
    std::vector<uint8_t> bad = ms;
    bad[0] ^= 0xFF;
    Message m3;
    Reader r4(bad);
    check(!message_parse(m3, r4), "bad magic rejected");

    // short command NUL-padded; parse recovers it
    Message m4;
    m4.command = "tx";
    m4.payload = {1, 2, 3};
    const std::vector<uint8_t> ms4 = message_serialize(m4);
    Message m5;
    Reader r5(ms4);
    check(message_parse(m5, r5) && m5.command == "tx" && m5.payload.size() == 3,
          "short command padding");

    // P2P part 2: CNode + sockets + version/verack handshake over socketpair.
    {
        int fa, fb;
        check(socket_pair(fa, fb), "socket_pair");
        CNode a{fa, 0x7f000001u, 8333, false};
        CNode b{fb, 0x7f000001u, 8333, true};
        // Interleaved handshake (single-threaded): both send version, both
        // recv, both send verack, both recv.
        check(node_send_version(a, 1, 0xA11CEULL), "a send version");
        check(node_send_version(b, 1, 0xB0BULL), "b send version");
        uint32_t pa = 0, pb = 0;
        uint64_t na = 0, nb = 0;
        check(node_recv_version(a, pa, na) && na == 0xB0BULL, "a recv version");
        check(node_recv_version(b, pb, nb) && nb == 0xA11CEULL, "b recv version");
        check(node_send_verack(a) && node_send_verack(b), "verack sent");
        check(node_recv_verack(a) && node_recv_verack(b), "verack recv");
        check(a.recv_version && b.recv_version && a.recv_verack && b.recv_verack,
              "handshake complete");
        // A framed message exchange over the connected sockets.
        Message tx;
        tx.command = "tx";
        tx.payload = {9, 8, 7};
        check(node_send(a, tx), "node_send tx");
        Message got;
        check(node_recv(b, got) && got.command == "tx" &&
                  got.payload == tx.payload,
              "node_recv tx");
        close_socket(fa);
        close_socket(fb);
    }

    // P2P part 3: addrman dedup + relay over a registry + StartNode/StopNode.
    {
        // addrman dedup
        AddrMan am;
        check(am.AddAddress(CAddress{0x7f000001u, 8333}), "addrman add");
        check(!am.AddAddress(CAddress{0x7f000001u, 8333}), "addrman dedup");
        check(am.AddAddress(CAddress{0x7f000002u, 8333}), "addrman add2");
        check(am.Size() == 2, "addrman size 2");

        // relay: two socketpair peers in a registry, relay an inv, both receive
        NodeRegistry reg;
        int fa, fb;
        check(socket_pair(fa, fb), "socket_pair");
        reg.Add(CNode{fa, 0, 0, false});
        reg.Add(CNode{fb, 0, 0, false});
        check(reg.Size() == 2, "registry size 2");
        CInv inv{INV_TX, {}};
        for (int i = 0; i < 32; i++) inv.hash.b[i] = uint8_t(i + 3);
        reg.RelayInventory(inv);
        CNode ra{fa, 0, 0, false}, rb{fb, 0, 0, false};
        Message ma, mb;
        check(node_recv(ra, ma) && ma.command == "inv", "peer fa gets inv");
        check(node_recv(rb, mb) && mb.command == "inv", "peer fb gets inv");
        CInv ia, ib;
        Reader ria(ma.payload), rib(mb.payload);
        check(inv_parse(ia, ria) && ia.hash == inv.hash, "relayed inv hash (fa)");
        check(inv_parse(ib, rib) && ib.hash == inv.hash, "relayed inv hash (fb)");
        close_socket(fa);
        close_socket(fb);

        // StartNode accepts an incoming peer; StopNode clears the registry.
        check(StartNode(38333), "StartNode");
        int client;
        check(connect_socket(0x7f000001u, 38333, client), "connect to node");
        for (int i = 0; i < 100 && Nodes().Size() < 1; i++)
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        check(Nodes().Size() >= 1, "peer accepted into registry");
        StopNode();
        check(Nodes().Size() == 0, "StopNode clears registry");
        close_socket(client);
    }

    // P2P part 3b: ProcessMessage dispatch + ConnectNode.
    {
        // ping -> pong
        {
            int fa, fb;
            check(socket_pair(fa, fb), "3b socket_pair");
            CNode n{fa, 0, 0, false};
            Message ping;
            ping.command = "ping";
            ping.payload = {1, 2, 3};
            check(ProcessMessage(n, ping), "ProcessMessage ping");
            CNode peer{fb, 0, 0, false};
            Message pong;
            check(node_recv(peer, pong) && pong.command == "pong" &&
                      pong.payload == ping.payload,
                  "ping -> pong");
            close_socket(fa);
            close_socket(fb);
        }
        // version -> verack
        {
            int fa, fb;
            socket_pair(fa, fb);
            CNode n{fa, 0, 0, false};
            Message ver;
            ver.command = "version";
            Writer wv;
            wv.u32le(1);
            wv.u64le(123);
            ver.payload = wv.buf;
            check(ProcessMessage(n, ver), "ProcessMessage version");
            CNode peer{fb, 0, 0, false};
            Message ack;
            check(node_recv(peer, ack) && ack.command == "verack",
                  "version -> verack");
            close_socket(fa);
            close_socket(fb);
        }
        // tx -> mempool (validate + add + relay)
        {
            g_utxo.map.clear();
            g_chain = Chain{};
            g_mempool.clear();
            Nodes().Clear();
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
            CNode n{};
            Message m;
            m.command = "tx";
            m.payload = tx_serialize(tx, true);
            check(ProcessMessage(n, m), "ProcessMessage tx");
            check(g_mempool.contains(txid(tx)), "tx -> mempool");
        }
        // block -> chain (validate + connect + relay)
        {
            g_utxo.map.clear();
            g_chain = Chain{};
            g_mempool.clear();
            Nodes().Clear();
            uint8_t gsk[SLHDSA_SK_SIZE], gpk[SLHDSA_PK_SIZE];
            genesis_keygen(gsk, gpk);
            Tx gcb = genesis_coinbase(gpk);
            g_utxo.put(OutPoint{txid(gcb), 0}, gcb.vout[0]);
            Tx tx;
            tx.version = 1;
            tx.locktime = 0;
            TxIn in;
            in.prev.txid = txid(gcb);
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
            blk.header.merkle = merkle_root({txid(gcb), txid(tx)});
            const Uint256 target = target_from_bits(blk.header.bits);
            bool solved = false;
            for (uint64_t nn = 0; nn < (1ull << 20); nn++) {
                blk.header.nonce = uint32_t(nn);
                if (block_hash(blk.header) <= target) { solved = true; break; }
            }
            check(solved, "3b block solved");
            blk.txs.push_back(gcb);
            blk.txs.push_back(tx);
            CNode n{};
            Message m;
            m.command = "block";
            m.payload = block_serialize(blk);
            check(ProcessMessage(n, m), "ProcessMessage block");
            check(g_chain.height == 1, "block -> chain height 1");
            check(g_chain.tip == block_hash(blk.header), "block -> chain tip");
        }
        // ConnectNode: outbound dial + handshake + registry
        {
            Nodes().Clear();
            check(StartNode(38334), "StartNode (3b)");
            CAddress a{0x7f000001u, 38334};
            check(ConnectNode(a), "ConnectNode handshake");
            check(Nodes().Size() >= 1, "ConnectNode -> registry");
            StopNode();
            check(Nodes().Size() == 0, "StopNode clears (3b)");
        }
    }

    // P2P part 3c: inv -> getdata (+ dedup) + getdata -> serve tx/block.
    {
        // inv_list roundtrip
        {
            CInv a{INV_TX, {}};
            for (int i = 0; i < 32; i++) a.hash.b[i] = uint8_t(i + 1);
            CInv b{INV_BLOCK, {}};
            for (int i = 0; i < 32; i++) b.hash.b[i] = uint8_t(0x20 + i);
            const std::vector<uint8_t> bytes = inv_list_serialize({a, b});
            std::vector<CInv> back;
            Reader r(bytes);
            check(inv_list_parse(back, r) && back.size() == 2 &&
                      back[0].hash.equal(a.hash) && back[1].hash.equal(b.hash) &&
                      back[0].type == INV_TX && back[1].type == INV_BLOCK,
                  "inv_list roundtrip");
        }
        // inv -> getdata for an unknown CInv; dedup on repeat.
        {
            g_known.clear();
            g_blocks.clear();
            g_mempool.clear();
            Nodes().Clear();
            int fa, fb;
            socket_pair(fa, fb);
            CNode n{fa, 0, 0, false};
            CInv inv{INV_TX, {}};
            for (int i = 0; i < 32; i++) inv.hash.b[i] = uint8_t(i + 7);
            Message m;
            m.command = "inv";
            m.payload = inv_list_serialize({inv});
            check(ProcessMessage(n, m), "ProcessMessage inv");
            CNode peer{fb, 0, 0, false};
            Message gd;
            check(node_recv(peer, gd) && gd.command == "getdata", "inv -> getdata");
            std::vector<CInv> got;
            Reader rg(gd.payload);
            check(inv_list_parse(got, rg) && got.size() == 1 &&
                      got[0].hash.equal(inv.hash),
                  "getdata requests the unknown inv");
            // Repeat the same inv -> already known -> no re-request.
            Message m2;
            m2.command = "inv";
            m2.payload = inv_list_serialize({inv});
            check(ProcessMessage(n, m2), "ProcessMessage inv (dup)");
            pollfd pf{fb, POLLIN, 0};
            check(poll(&pf, 1, 0) == 0, "dup inv -> no re-request");
            close_socket(fa);
            close_socket(fb);
        }
        // getdata -> serve tx (from the mempool).
        {
            g_known.clear();
            g_blocks.clear();
            g_mempool.clear();
            g_utxo.map.clear();
            Nodes().Clear();
            uint8_t gsk[SLHDSA_SK_SIZE], gpk[SLHDSA_PK_SIZE];
            genesis_keygen(gsk, gpk);
            Tx gcb = genesis_coinbase(gpk);
            g_utxo.put(OutPoint{txid(gcb), 0}, gcb.vout[0]);
            Tx tx;
            tx.version = 1;
            tx.locktime = 0;
            TxIn in;
            in.prev.txid = txid(gcb);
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
            check(g_mempool.add(tx, g_utxo), "3c mempool add");
            int fa, fb;
            socket_pair(fa, fb);
            CNode n{fa, 0, 0, false};
            Message m;
            m.command = "getdata";
            m.payload = inv_list_serialize({CInv{INV_TX, txid(tx)}});
            check(ProcessMessage(n, m), "ProcessMessage getdata tx");
            CNode peer{fb, 0, 0, false};
            Message got;
            check(node_recv(peer, got) && got.command == "tx", "getdata -> serve tx");
            Tx served;
            Reader rg(got.payload);
            tx_deserialize(served, rg, true);
            check(txid(served).equal(txid(tx)), "served tx matches");
            close_socket(fa);
            close_socket(fb);
        }
        // getdata -> serve block (from the block store).
        {
            g_known.clear();
            g_blocks.clear();
            Nodes().Clear();
            uint8_t gsk[SLHDSA_SK_SIZE], gpk[SLHDSA_PK_SIZE];
            genesis_keygen(gsk, gpk);
            Tx gcb = genesis_coinbase(gpk);
            Block blk;
            blk.header.version = 1;
            blk.header.prev = Uint256();
            blk.header.time = GENESIS_TIME;
            blk.header.bits = 0x1F00FFFFu;
            blk.header.merkle = merkle_root({txid(gcb)});
            blk.header.nonce = 0;
            blk.txs.push_back(gcb);
            g_blocks[block_hash(blk.header)] = blk;
            int fa, fb;
            socket_pair(fa, fb);
            CNode n{fa, 0, 0, false};
            Message m;
            m.command = "getdata";
            m.payload = inv_list_serialize({CInv{INV_BLOCK, block_hash(blk.header)}});
            check(ProcessMessage(n, m), "ProcessMessage getdata block");
            CNode peer{fb, 0, 0, false};
            Message got;
            check(node_recv(peer, got) && got.command == "block",
                  "getdata -> serve block");
            Block sb;
            Reader rg(got.payload);
            block_deserialize(sb, rg);
            check(block_hash(sb.header).equal(block_hash(blk.header)),
                  "served block matches");
            close_socket(fa);
            close_socket(fb);
        }
    }

    /* ---- node mining: GenerateToAddress mines coinbase blocks ---- */
    {
        g_chain = Chain{};
        g_utxo.map.clear();
        g_blocks.clear();
        g_known.clear();
        g_mempool.clear();
        uint8_t gsk[SLHDSA_SK_SIZE], gpk[SLHDSA_PK_SIZE];
        genesis_keygen(gsk, gpk);
        Uint256 gpk_u;
        std::memcpy(gpk_u.b, gpk, 32);
        Tx gcb = genesis_coinbase(gpk);
        BlockHeader gh;
        check(genesis_header(gh, gcb, GENESIS_TIME, 0x1F00FFFFu, 1u << 20),
              "mining: genesis header solved");
        Block gblk;
        gblk.header = gh;
        gblk.txs.push_back(gcb);
        check(g_chain.connect(gblk, Uint256(), g_utxo), "mining: connect genesis");
        g_blocks[block_hash(gh)] = gblk;
        const uint64_t h0 = g_chain.height;

        std::vector<Uint256> hashes;
        check(GenerateToAddress(3, gpk_u, hashes), "GenerateToAddress mines 3");
        check(g_chain.height == h0 + 3, "mining: height +3");
        check(hashes.size() == 3, "mining: 3 hashes returned");
        check(g_chain.tip.equal(hashes[2]), "mining: tip = last mined block");
        check(g_blocks.count(hashes[2]) == 1, "mining: block stored in g_blocks");
    }

    /* ---- mempool-confirming: mining confirms a mempool tx ---- */
    {
        g_chain = Chain{};
        g_utxo.map.clear();
        g_blocks.clear();
        g_known.clear();
        g_mempool.clear();
        uint8_t gsk[SLHDSA_SK_SIZE], gpk[SLHDSA_PK_SIZE];
        genesis_keygen(gsk, gpk);
        Uint256 gpk_u;
        std::memcpy(gpk_u.b, gpk, 32);
        Tx gcb = genesis_coinbase(gpk);
        BlockHeader gh;
        check(genesis_header(gh, gcb, GENESIS_TIME, 0x1F00FFFFu, 1u << 20),
              "mc: genesis header solved");
        Block gblk;
        gblk.header = gh;
        gblk.txs.push_back(gcb);
        check(g_chain.connect(gblk, Uint256(), g_utxo), "mc: connect genesis");
        g_blocks[block_hash(gh)] = gblk;
        const Uint256 gcb_id = txid(gcb);

        // a spend tx in the mempool (spends gcb.vout[0], no fee)
        Tx tx;
        tx.version = 1;
        tx.locktime = 0;
        TxIn in;
        in.prev = OutPoint{gcb_id, 0};
        in.scriptSig.clear();
        tx.vin.push_back(in);
        TxOut out;
        out.amount = gcb.vout[0].amount;
        out.scriptPubKey = ScriptP2PK(gpk_u);
        tx.vout.push_back(out);
        const Uint256 sh = sighash(tx, 0, 0);
        std::vector<uint8_t> sig(SLHDSA_SIG_SIZE);
        slhdsa_sign(sig.data(), gsk, sh.b, 32, nullptr);
        CScript ss;
        PushScript(ss, sig.data(), sig.size());
        tx.vin[0].scriptSig = ss;
        check(g_mempool.add(tx, g_utxo), "mc: mempool add");
        check(g_mempool.size() == 1, "mc: mempool has 1 tx");

        // mine — the mempool tx is confirmed (dropped from the pool)
        std::vector<Uint256> hashes;
        check(GenerateToAddress(1, gpk_u, hashes), "mc: mine 1 block");
        check(g_mempool.empty(), "mc: tx confirmed (dropped from mempool)");
        check(g_chain.height == 2, "mc: height 2");
        check(g_blocks.count(hashes[0]) == 1, "mc: block stored");
        const Block mb = g_blocks.at(hashes[0]);
        check(mb.txs.size() == 2, "mc: block = coinbase + the tx");
        check(mb.txs.size() == 2 && txid(mb.txs[1]).equal(txid(tx)),
              "mc: block confirms the tx");
    }

    /* ---- headers-first sync: a peer's headers pull the node up ---- */
    {
        g_chain = Chain{};
        g_utxo.map.clear();
        g_blocks.clear();
        g_known.clear();
        g_mempool.clear();
        uint8_t gsk[SLHDSA_SK_SIZE], gpk[SLHDSA_PK_SIZE];
        genesis_keygen(gsk, gpk);
        Uint256 gpk_u;
        std::memcpy(gpk_u.b, gpk, 32);
        // the node's chain: genesis only
        Tx gcb = genesis_coinbase(gpk);
        BlockHeader gh;
        check(genesis_header(gh, gcb, GENESIS_TIME, 0x1F00FFFFu, 1u << 20),
              "sync: genesis header solved");
        Block gblk;
        gblk.header = gh;
        gblk.txs.push_back(gcb);
        check(g_chain.connect(gblk, Uint256(), g_utxo), "sync: connect genesis");
        g_blocks[block_hash(gh)] = gblk;
        // the peer's extra blocks b1, b2 (coinbase, chained off genesis)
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
            TxOut o;
            o.amount = subsidy(height);
            o.scriptPubKey = ScriptP2PK(pk);
            cb.vout.push_back(o);
            blk.txs.push_back(cb);
            blk.header.merkle = merkle_root({txid(cb)});
            const Uint256 target = target_from_bits(blk.header.bits);
            for (uint64_t nn = 0; nn < (1ull << 20); nn++) {
                blk.header.nonce = uint32_t(nn);
                if (block_hash(blk.header) <= target) break;
            }
            return blk;
        };
        const Block b1 = mk(block_hash(gh), GENESIS_TIME + 600, 1, gpk_u);
        const Block b2 = mk(block_hash(b1.header), GENESIS_TIME + 1200, 2, gpk_u);

        int fa, fb;
        socket_pair(fa, fb);
        CNode node{fa, 0, 0, false};
        CNode peer{fb, 0, 0, false};

        // peer sends its headers (b1, b2) to the node
        Message hm;
        hm.command = "headers";
        hm.payload = header_list_serialize({b1.header, b2.header});
        check(node_send(peer, hm), "sync: peer sends headers");

        // node receives + processes -> validates the chain + getdata's b1, b2
        Message got;
        check(node_recv(node, got), "sync: node recv");
        check(got.command == "headers", "sync: node got headers");
        check(ProcessMessage(node, got), "sync: process headers");

        // the node requested the missing blocks; the peer serves them
        Message gd;
        check(node_recv(peer, gd), "sync: peer recv getdata");
        check(gd.command == "getdata", "sync: node requested blocks");
        std::vector<CInv> invs;
        Reader rr(gd.payload);
        inv_list_parse(invs, rr);
        check(invs.size() == 2, "sync: requested 2 blocks");
        for (const CInv& inv : invs) {
            Message b;
            b.command = "block";
            b.payload = inv.hash.equal(block_hash(b1.header))
                            ? block_serialize(b1) : block_serialize(b2);
            check(node_send(peer, b), "sync: peer serves block");
        }

        // node receives + connects the blocks (in order) -> caught up
        for (int k = 0; k < 2; k++) {
            Message bm;
            check(node_recv(node, bm), "sync: node recv block");
            check(ProcessMessage(node, bm), "sync: process block");
        }
        check(g_chain.height == 3, "sync: node caught up (height 3)");
        check(g_chain.tip.equal(block_hash(b2.header)), "sync: tip = peer's tip");
        close_socket(fa);
        close_socket(fb);
    }

    /* ---- node serve headers: a peer's getheaders pulls our chain ---- */
    {
        g_chain = Chain{};
        g_utxo.map.clear();
        g_blocks.clear();
        g_known.clear();
        g_mempool.clear();
        uint8_t gsk[SLHDSA_SK_SIZE], gpk[SLHDSA_PK_SIZE];
        genesis_keygen(gsk, gpk);
        Uint256 gpk_u;
        std::memcpy(gpk_u.b, gpk, 32);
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
            TxOut o;
            o.amount = subsidy(height);
            o.scriptPubKey = ScriptP2PK(pk);
            cb.vout.push_back(o);
            blk.txs.push_back(cb);
            blk.header.merkle = merkle_root({txid(cb)});
            const Uint256 target = target_from_bits(blk.header.bits);
            for (uint64_t nn = 0; nn < (1ull << 20); nn++) {
                blk.header.nonce = uint32_t(nn);
                if (block_hash(blk.header) <= target) break;
            }
            return blk;
        };
        Tx gcb = genesis_coinbase(gpk);
        BlockHeader gh;
        check(genesis_header(gh, gcb, GENESIS_TIME, 0x1F00FFFFu, 1u << 20),
              "sh: genesis header solved");
        Block gblk;
        gblk.header = gh;
        gblk.txs.push_back(gcb);
        check(g_chain.connect(gblk, Uint256(), g_utxo), "sh: connect genesis");
        g_blocks[block_hash(gh)] = gblk;
        const Block b1 = mk(block_hash(gh), GENESIS_TIME + 600, 1, gpk_u);
        const Block b2 = mk(block_hash(b1.header), GENESIS_TIME + 1200, 2, gpk_u);
        check(g_chain.connect(b1, block_hash(gh), g_utxo), "sh: connect b1");
        g_blocks[block_hash(b1.header)] = b1;
        check(g_chain.connect(b2, block_hash(b1.header), g_utxo), "sh: connect b2");
        g_blocks[block_hash(b2.header)] = b2;
        check(g_chain.height == 3, "sh: chain height 3");

        int fa, fb;
        socket_pair(fa, fb);
        CNode node{fa, 0, 0, false};
        CNode peer{fb, 0, 0, false};

        // peer requests 2 headers
        Message rq;
        rq.command = "getheaders";
        Writer w;
        w.varuint(2);
        rq.payload = w.buf;
        check(node_send(peer, rq), "sh: peer sends getheaders");

        // node processes -> answers with headers
        Message gm;
        check(node_recv(node, gm), "sh: node recv");
        check(gm.command == "getheaders", "sh: node got getheaders");
        check(ProcessMessage(node, gm), "sh: process getheaders");

        // peer receives the headers
        Message got;
        check(node_recv(peer, got), "sh: peer recv");
        check(got.command == "headers", "sh: node answered headers");
        std::vector<BlockHeader> hs;
        Reader rr(got.payload);
        check(header_list_parse(hs, rr), "sh: parse headers");
        check(hs.size() == 2, "sh: 2 headers");
        // genesis->tip, the last 2 = b1, b2 (the most recent)
        check(hs.size() == 2 &&
                  block_hash(hs[0]).equal(block_hash(b1.header)) &&
                  block_hash(hs[1]).equal(block_hash(b2.header)),
              "sh: served the most recent (b1, b2)");
        close_socket(fa);
        close_socket(fb);
    }

    if (failures == 0) std::printf("test_net: ok\n");
    return failures != 0;
}