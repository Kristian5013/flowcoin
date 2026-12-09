// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// flc.cpp — FlowCoin CLI harness. Role: tools/ (a harness — the user
// surface, not the node). Commands:
//
//   gen    [seedfile] [skfile] [pkfile]  SLH-DSA keygen (zero-seed, or from
//                                         seedfile); writes sk/pk (default
//                                         sk.dat / pk.dat); prints the address.
//   addr   <pkfile>                      pk → Base58Check address.
//   sign   <skfile> <msgfile> [sigfile]  SLH-DSA sign (deterministic).
//   verify <pkfile> <msgfile> <sigfile>  SLH-DSA verify; prints ok / FAIL.
//   mine   <nblocks> [bits] [dir]        genesis + n coinbase blocks (PoW
//                                         nonce search); prints each; persists
//                                         the node state to dir (flc.db).
//   info   [dir]                         load the node state from dir; print
//                                         height / tip / utxo / wallet balance.
//   send   <amount> [dir]                build + sign a spend from the wallet
//                                         to a new address; print the txid.
//   rpcd   [port] [dir]                  RPC server daemon: load the node state
//                                         from dir, serve JSON-RPC until stop,
//                                         then save the state back (rpc-mined
//                                         blocks survive a restart).
//   rpc    <method> [params...]          RPC client: call a method on the running
//                                         server (127.0.0.1:39000); print the reply.

#include "base58.h"
#include "db.h"
#include "slh-dsa-shake-128s/slhdsa.h"
#include "main.h"
#include "wallet.h"
#include "script.h"   // ScriptP2PK (coinbase_tx)
#include "rpc.h"      // Json / StartRpc / StopRpc / RpcRunning
#include "net.h"      // connect_socket / send_all / close_socket

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

static std::string hexof(const Uint256& u)
{
    static const char H[] = "0123456789abcdef";
    std::string s;
    s.reserve(64);
    for (int i = 31; i >= 0; i--) {
        s += H[u.b[i] >> 4];
        s += H[u.b[i] & 15];
    }
    return s;
}

static void usage()
{
    std::printf(
        "flc gen    [seedfile] [skfile] [pkfile]\n"
        "flc addr   <pkfile>\n"
        "flc sign   <skfile> <msgfile> [sigfile]\n"
        "flc verify <pkfile> <msgfile> <sigfile>\n"
        "flc mine   <nblocks> [bits] [dir]\n"
        "flc info   [dir]\n"
        "flc send   <amount> [dir]\n"
        "flc rpcd   [port] [dir]\n"
        "flc rpc    <method> [params...]\n");
}

// A coinbase tx at a height: null outpoint, empty sig, subsidy(height) to pk,
// locktime = height (so each block's coinbase is distinct → distinct txid).
static Tx coinbase_tx(const uint8_t pk[SLHDSA_PK_SIZE], uint64_t height)
{
    Tx tx;
    tx.version = 1;
    tx.locktime = uint32_t(height);
    TxIn in;
    in.prev = OutPoint{}; // null outpoint
    in.scriptSig.clear();
    tx.vin.push_back(in);
    TxOut out;
    out.amount = subsidy(height);
    Uint256 pk_u;
    std::memcpy(pk_u.b, pk, 32);
    out.scriptPubKey = ScriptP2PK(pk_u);
    tx.vout.push_back(out);
    return tx;
}

int main(int argc, char** argv)
{
    if (argc < 2) {
        usage();
        return 1;
    }
    const std::string cmd = argv[1];

    if (cmd == "gen") {
        uint8_t seed[SLHDSA_SEED_SIZE] = {0};
        if (argc > 2) {
            std::vector<uint8_t> s;
            if (!read_file(argv[2], s) || s.size() < SLHDSA_SEED_SIZE) {
                std::printf("gen: bad seed file\n");
                return 1;
            }
            std::memcpy(seed, s.data(), SLHDSA_SEED_SIZE);
        }
        const std::string skf = argc > 3 ? argv[3] : "sk.dat";
        const std::string pkf = argc > 4 ? argv[4] : "pk.dat";
        std::vector<uint8_t> sk(SLHDSA_SK_SIZE), pk(SLHDSA_PK_SIZE);
        slhdsa_keygen(sk.data(), pk.data(), seed);
        write_file(skf, sk);
        write_file(pkf, pk);
        std::printf("address: %s\n", address_from_pk(pk.data()).c_str());
        std::printf("wrote %s %s\n", skf.c_str(), pkf.c_str());
        return 0;
    }

    if (cmd == "addr") {
        if (argc < 3) { usage(); return 1; }
        std::vector<uint8_t> pk;
        if (!read_file(argv[2], pk) || pk.size() < SLHDSA_PK_SIZE) {
            std::printf("addr: bad pk file\n");
            return 1;
        }
        std::printf("%s\n", address_from_pk(pk.data()).c_str());
        return 0;
    }

    if (cmd == "sign") {
        if (argc < 4) { usage(); return 1; }
        std::vector<uint8_t> sk, m;
        if (!read_file(argv[2], sk) || sk.size() < SLHDSA_SK_SIZE) {
            std::printf("sign: bad sk file\n");
            return 1;
        }
        read_file(argv[3], m);
        const std::string sigf = argc > 4 ? argv[4] : "sig.dat";
        std::vector<uint8_t> sig(SLHDSA_SIG_SIZE);
        slhdsa_sign(sig.data(), sk.data(), m.data(), m.size(), nullptr);
        write_file(sigf, sig);
        std::printf("wrote %s\n", sigf.c_str());
        return 0;
    }

    if (cmd == "verify") {
        if (argc < 5) { usage(); return 1; }
        std::vector<uint8_t> pk, m, sig;
        read_file(argv[2], pk);
        read_file(argv[3], m);
        read_file(argv[4], sig);
        if (pk.size() < SLHDSA_PK_SIZE || sig.size() < SLHDSA_SIG_SIZE) {
            std::printf("verify: bad input\n");
            return 1;
        }
        const bool ok = slhdsa_verify(pk.data(), m.data(), m.size(), sig.data());
        std::printf("%s\n", ok ? "ok" : "FAIL");
        return ok ? 0 : 1;
    }

    if (cmd == "mine") {
        if (argc < 3) { usage(); return 1; }
        const long n = std::atol(argv[2]);
        const uint32_t bits =
            argc > 3 ? uint32_t(std::strtoul(argv[3], nullptr, 0)) : 0x1F00FFFFu;
        const std::string dir = argc > 4 ? argv[4] : "flc.db";
        const uint64_t nonce_limit = 1ull << 24;

        // fresh node state
        g_chain = Chain{};
        g_utxo.map.clear();
        g_mempool.clear();
        g_blocks.clear();
        g_known.clear();
        g_wallet.Clear();

        // genesis
        uint8_t gsk[SLHDSA_SK_SIZE], gpk[SLHDSA_PK_SIZE];
        genesis_keygen(gsk, gpk);
        // the genesis key owns the coinbase coins -> put it in the wallet
        WalletKey gk;
        std::memcpy(gk.pk.b, gpk, 32);
        gk.sk.assign(gsk, gsk + SLHDSA_SK_SIZE);
        g_wallet.AddKey(gk);
        Tx gcb = genesis_coinbase(gpk);
        BlockHeader gh;
        if (!genesis_header(gh, gcb, GENESIS_TIME, bits, nonce_limit)) {
            std::printf("mine: genesis unsolved (bits %#x)\n", bits);
            return 1;
        }
        Block gblk;
        gblk.header = gh;
        gblk.txs.push_back(gcb);
        if (!g_chain.connect(gblk, Uint256(), g_utxo)) {
            std::printf("mine: genesis connect failed\n");
            return 1;
        }
        g_blocks[block_hash(gblk.header)] = gblk;
        std::printf("height %llu  tip %s\n",
                    (unsigned long long)g_chain.height, hexof(g_chain.tip).c_str());

        // n-1 more coinbase blocks
        const Uint256 target = target_from_bits(bits);
        for (long h = 1; h < n; h++) {
            Tx cb = coinbase_tx(gpk, (uint64_t)h);
            BlockHeader bh;
            bh.version = 1;
            bh.prev = g_chain.tip;
            bh.merkle = merkle_root({txid(cb)});
            bh.time = gh.time + 600u * uint32_t(h);
            bh.bits = bits;
            bool solved = false;
            for (uint64_t nonce = 0; nonce < nonce_limit; nonce++) {
                bh.nonce = uint32_t(nonce);
                if (block_hash(bh) <= target) { solved = true; break; }
            }
            if (!solved) {
                std::printf("mine: block %ld unsolved (bits %#x)\n", h, bits);
                return 1;
            }
            Block blk;
            blk.header = bh;
            blk.txs.push_back(cb);
            if (!g_chain.connect(blk, g_chain.tip, g_utxo)) {
                std::printf("mine: connect failed at %ld\n", h);
                return 1;
            }
            g_blocks[block_hash(bh)] = blk;
            std::printf("height %llu  tip %s\n",
                        (unsigned long long)g_chain.height, hexof(g_chain.tip).c_str());
        }

        // persist: utxo -> ChainState, wallet -> CWalletDB, addrman -> CAddrDB,
        // chain/blocks/known -> blob.
        if (!SaveNodeStateDB(dir)) {
            std::printf("mine: save failed\n");
            return 1;
        }
        std::printf("saved node state to %s (height %llu, utxo %zu)\n",
                    dir.c_str(), (unsigned long long)g_chain.height,
                    g_utxo.size());
        return 0;
    }

    if (cmd == "info") {
        const std::string dir = argc > 2 ? argv[2] : "flc.db";
        if (!LoadNodeStateDB(dir)) {
            std::printf("no node state in %s (run: flc mine <n>)\n", dir.c_str());
            return 1;
        }
        std::printf("height %llu\n", (unsigned long long)g_chain.height);
        std::printf("tip    %s\n", hexof(g_chain.tip).c_str());
        std::printf("utxo   %zu\n", g_utxo.size());
        std::printf("wallet %zu keys, balance %lld\n", g_wallet.Size(),
                    (long long)g_wallet.Balance(g_utxo));
        if (!g_wallet.keys.empty())
            std::printf("address %s\n",
                        address_p2pkh(g_wallet.keys.begin()->first).c_str());
        return 0;
    }

    if (cmd == "send") {
        if (argc < 3) { usage(); return 1; }
        const long long amount = std::atoll(argv[2]);
        const std::string dir = argc > 3 ? argv[3] : "flc.db";
        if (!LoadNodeStateDB(dir)) {
            std::printf("send: no node state in %s (run: flc mine <n>)\n",
                        dir.c_str());
            return 1;
        }
        // recipient: a deterministic "new" address (seed 0xFF)
        uint8_t seed[SLHDSA_SEED_SIZE] = {0};
        seed[0] = 0xFF;
        uint8_t rsk[SLHDSA_SK_SIZE], rpk[SLHDSA_PK_SIZE];
        slhdsa_keygen(rsk, rpk, seed);
        Uint256 to_pk;
        std::memcpy(to_pk.b, rpk, 32);
        Tx tx;
        if (!g_wallet.Send(g_utxo, to_pk, amount, tx)) {
            std::printf("send: wallet can't cover %lld\n", amount);
            return 1;
        }
        std::vector<OutPoint> spent;
        if (!validate_tx(tx, utxo_as_get, &g_utxo, spent)) {
            std::printf("send: tx failed validation\n");
            return 1;
        }
        g_mempool.add(tx, g_utxo);
        std::printf("sent %lld to %s\n", amount, address_from_pk(rpk).c_str());
        std::printf("txid %s\n", hexof(txid(tx)).c_str());
        return 0;
    }

    if (cmd == "rpcd") {
        const uint16_t port = argc > 2 ? uint16_t(std::atoi(argv[2])) : 39000;
        const std::string dir = argc > 3 ? argv[3] : "flc.db";
        LoadNodeStateDB(dir);   // serve the persisted node state
        if (!StartRpc(port)) {
            std::printf("rpcd: StartRpc failed (port %u)\n", port);
            return 1;
        }
        std::printf("rpcd serving on 127.0.0.1:%u (dir %s) — flc rpc stop to end\n",
                    port, dir.c_str());
        while (RpcRunning())
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        StopRpc();
        SaveNodeStateDB(dir);   // persist what the rpc session changed (mined blocks)
        return 0;
    }

    if (cmd == "rpc") {
        if (argc < 3) { usage(); return 1; }
        Json req = Json::of_obj();
        req.set("jsonrpc", Json::of_str("1.0"));
        req.set("method", Json::of_str(argv[2]));
        Json params = Json::of_arr();
        for (int a = 3; a < argc; a++) {
            const std::string s = argv[a];
            char* end = nullptr;
            const double d = std::strtod(s.c_str(), &end);
            if (!s.empty() && end && *end == '\0')
                params.add(Json::of_num(d));     // a numeric param
            else
                params.add(Json::of_str(s));     // a string param
        }
        req.set("params", params);
        req.set("id", Json::of_num(1));
        const std::string out = json_write(req) + "\n";
        int c;
        if (!connect_socket(0x7F000001, 39000, c)) {
            std::printf("rpc: can't reach 127.0.0.1:39000 (run: flc rpcd)\n");
            return 1;
        }
        send_all(c, reinterpret_cast<const uint8_t*>(out.data()), out.size());
        std::string resp;
        for (;;) {
            char ch;
            const ssize_t n = ::recv(c, &ch, 1, 0);
            if (n <= 0) break;
            if (ch == '\n') break;
            resp.push_back(ch);
        }
        close_socket(c);
        std::printf("%s\n", resp.c_str());
        return 0;
    }

    usage();
    return 1;
}