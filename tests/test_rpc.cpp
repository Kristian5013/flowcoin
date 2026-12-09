// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// test_rpc — the RPC layer: JSON round-trip, the method dispatch (getinfo /
// getblockchaininfo / listunspent / getblock / stop / not-found), and a socket
// round-trip through the server.

#include "rpc.h"
#include "main.h"
#include "net.h"
#include "wallet.h"
#include "slh-dsa-shake-128s/slhdsa.h"
#include "script.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

static int failures = 0;
static void check(bool ok, const char* what)
{
    if (!ok) { std::printf("FAIL: %s\n", what); failures++; }
}

// the "result" member of a response (null Json when absent / unparseable)
static Json rpc_result(const std::string& resp)
{
    Json j;
    if (json_parse(resp, j)) {
        const Json* r = j.find("result");
        if (r) return *r;
    }
    return Json();
}

static std::string hex_of(const Uint256& u)
{
    static const char H[] = "0123456789abcdef";
    std::string s;
    for (int i = 31; i >= 0; i--) { s += H[u.b[i] >> 4]; s += H[u.b[i] & 15]; }
    return s;
}

int main()
{
    // JSON round-trip
    {
        Json j = Json::of_obj();
        j.set("s", Json::of_str("hi\"\\there"));
        j.set("n", Json::of_num(42));
        j.set("b", Json::of_bool(true));
        Json arr = Json::of_arr();
        arr.add(Json::of_num(1));
        arr.add(Json::of_str("x"));
        j.set("a", arr);
        const std::string w = json_write(j);
        Json v;
        check(json_parse(w, v), "JSON round-trip parse");
        check(v.find("s") && v.find("s")->str == "hi\"\\there", "JSON string rt");
        check(v.find("n") && v.find("n")->num == 42, "JSON number rt");
        check(v.find("b") && v.find("b")->b, "JSON bool rt");
        check(v.find("a") && v.find("a")->arr.size() == 2, "JSON array rt");
    }

    // node globals for the methods
    g_utxo.map.clear();
    g_chain = Chain{};
    g_mempool.clear();
    g_blocks.clear();
    g_known.clear();
    g_wallet.Clear();
    uint8_t gsk[SLHDSA_SK_SIZE], gpk[SLHDSA_PK_SIZE];
    genesis_keygen(gsk, gpk);
    Tx gcb = genesis_coinbase(gpk);
    const Uint256 gcb_id = txid(gcb);
    Uint256 gpk_u;
    std::memcpy(gpk_u.b, gpk, 32);
    g_utxo.put(OutPoint{gcb_id, 0}, gcb.vout[0]);
    g_chain.height = 3;
    for (int i = 0; i < 32; i++) g_chain.tip.b[i] = uint8_t(0xA0 + i);
    WalletKey wk;
    wk.pk = gpk_u;
    wk.sk.assign(gsk, gsk + SLHDSA_SK_SIZE);
    g_wallet.AddKey(wk);
    Block blk;
    blk.header.version = 1;
    blk.header.prev = Uint256();
    blk.header.time = GENESIS_TIME + 600;
    blk.header.bits = 0x1F00FFFFu;
    blk.header.merkle = merkle_root({gcb_id});
    blk.txs.push_back(gcb);
    g_blocks[block_hash(blk.header)] = blk;

    // getinfo
    {
        Json r = rpc_result(RpcHandle(R"({"method":"getinfo","id":1})"));
        check(r.type == Json::Obj, "getinfo returns an object");
        check(r.find("height") && r.find("height")->num == 3, "getinfo height");
        check(r.find("wallet_keys") && r.find("wallet_keys")->num == 1, "getinfo wallet_keys");
        check(r.find("tip") && r.find("tip")->type == Json::Str, "getinfo tip");
    }
    // getblockchaininfo
    {
        Json r = rpc_result(RpcHandle(R"({"method":"getblockchaininfo","id":2})"));
        check(r.find("height") && r.find("height")->num == 3, "getblockchaininfo height");
        check(r.find("chain") && r.find("chain")->str == "main", "getblockchaininfo chain");
    }
    // listunspent — the wallet owns gcb.vout[0]
    {
        Json r = rpc_result(RpcHandle(R"({"method":"listunspent","id":3})"));
        check(r.type == Json::Arr && r.arr.size() == 1, "listunspent 1 coin");
        check(r.arr.size() == 1 && r.arr[0].find("amount") &&
                  r.arr[0].find("amount")->num == double(gcb.vout[0].amount),
              "listunspent amount");
    }
    // getblock
    {
        const std::string h = hex_of(block_hash(blk.header));
        const std::string req =
            R"({"method":"getblock","params":[")" + h + R"("],"id":4})";
        Json r = rpc_result(RpcHandle(req));
        check(r.find("ntx") && r.find("ntx")->num == 1, "getblock ntx");
        check(r.find("txids") && r.find("txids")->arr.size() == 1, "getblock txids");
    }
    // method not found -> error
    {
        Json j;
        json_parse(RpcHandle(R"({"method":"bogus","id":5})"), j);
        check(j.find("error") != nullptr, "method not found -> error");
    }
    // stop -> true
    {
        Json r = rpc_result(RpcHandle(R"({"method":"stop","id":6})"));
        check(r.type == Json::Bool && r.b, "stop -> true");
    }
    // getnewaddress — the wallet's P2PKH receive address
    {
        Json r = rpc_result(RpcHandle(R"({"method":"getnewaddress","id":8})"));
        check(r.type == Json::Str && !r.str.empty(), "getnewaddress returns an address");
    }
    // setlabel / getlabel / listaddresses
    {
        Json j;
        json_parse(RpcHandle(R"({"method":"setlabel","params":["addr1","lab1"],"id":9})"), j);
        check(j.find("result") && j.find("result")->b, "setlabel -> true");
        Json r = rpc_result(RpcHandle(R"({"method":"getlabel","params":["addr1"],"id":10})"));
        check(r.type == Json::Str && r.str == "lab1", "getlabel");
        Json la = rpc_result(RpcHandle(R"({"method":"listaddresses","id":11})"));
        check(la.type == Json::Arr && la.arr.size() == 1, "listaddresses 1 address");
        check(la.arr.size() == 1 && la.arr[0].find("address") &&
                  la.arr[0].find("label"),
              "listaddresses entry has address+label");
    }
    // listtransactions — the wallet's history (do a send first)
    {
        Uint256 to_pk;
        for (int i = 0; i < 32; i++) to_pk.b[i] = uint8_t(0x5A + i);
        Tx tx;
        check(g_wallet.Send(g_utxo, to_pk, 100, tx), "listtransactions: send builds");
        Json la = rpc_result(RpcHandle(R"({"method":"listtransactions","id":12})"));
        check(la.type == Json::Arr && la.arr.size() == 1, "listtransactions 1 entry");
        check(la.arr.size() == 1 && la.arr[0].find("txid") &&
                  la.arr[0].find("amount") && la.arr[0].find("time"),
              "listtransactions entry has txid/amount/time");
    }
    // generatetoaddress — the node mines blocks to a recipient
    {
        Uint256 rp;
        for (int i = 0; i < 32; i++) rp.b[i] = uint8_t(0x77);
        static const char H[] = "0123456789abcdef";
        std::string pkhex;
        for (int i = 31; i >= 0; i--) { pkhex += H[rp.b[i] >> 4]; pkhex += H[rp.b[i] & 15]; }
        const std::string req =
            R"({"method":"generatetoaddress","params":[2,")" + pkhex + R"("],"id":13})";
        Json r = rpc_result(RpcHandle(req));
        check(r.type == Json::Arr && r.arr.size() == 2, "generatetoaddress mines 2");
    }
    // estimatesmartfee — the wallet's fee rate
    {
        Json r = rpc_result(RpcHandle(R"({"method":"estimatesmartfee","id":14})"));
        check(r.type == Json::Num && r.num == double(FEE_SAT_PER_BYTE),
              "estimatesmartfee returns the fee rate");
    }
    // gettxout — the utxo at an outpoint (gcb.vout[0] is in g_utxo)
    {
        static const char H[] = "0123456789abcdef";
        std::string txid_hex;
        for (int i = 31; i >= 0; i--) {
            txid_hex += H[gcb_id.b[i] >> 4];
            txid_hex += H[gcb_id.b[i] & 15];
        }
        const std::string req =
            R"({"method":"gettxout","params":[")" + txid_hex + R"(",0],"id":15})";
        Json r = rpc_result(RpcHandle(req));
        check(r.type == Json::Obj && r.find("amount") != nullptr,
              "gettxout returns the utxo");
    }
    // validateaddress — a wallet P2PKH address is valid
    {
        const std::string addr = address_p2pkh(wk.pk);
        const std::string req =
            R"({"method":"validateaddress","params":[")" + addr + R"("],"id":16})";
        Json r = rpc_result(RpcHandle(req));
        check(r.find("isvalid") && r.find("isvalid")->b, "validateaddress valid");
    }
    // getconnectioncount / ping
    {
        Json c = rpc_result(RpcHandle(R"({"method":"getconnectioncount","id":17})"));
        check(c.type == Json::Num, "getconnectioncount returns a number");
        Json p = rpc_result(RpcHandle(R"({"method":"ping","id":18})"));
        check(p.type == Json::Bool && p.b, "ping returns true");
    }

    // socket round-trip: StartRpc + a client request / response
    {
        check(StartRpc(39001), "StartRpc");
        int c;
        check(connect_socket(0x7F000001, 39001, c), "rpc client connect");
        const std::string req =
            std::string(R"({"method":"getblockchaininfo","id":7})") + "\n";
        check(send_all(c, reinterpret_cast<const uint8_t*>(req.data()), req.size()),
              "rpc send");
        std::string resp;
        for (;;) {
            char ch;
            const ssize_t n = ::recv(c, &ch, 1, 0);
            if (n <= 0) break;
            if (ch == '\n') break;
            resp.push_back(ch);
        }
        Json j;
        check(json_parse(resp, j), "rpc socket response parses");
        check(j.find("result") && j.find("result")->find("height"),
              "rpc socket getblockchaininfo");
        close_socket(c);
        StopRpc();
    }

    // HTTP: GET / -> the HTML dashboard; POST / -> JSON-RPC over HTTP
    {
        check(StartRpc(39002), "http StartRpc");
        int c;
        check(connect_socket(0x7F000001, 39002, c), "http connect");
        // GET / -> the dashboard
        const std::string get = "GET / HTTP/1.1\r\n\r\n";
        send_all(c, reinterpret_cast<const uint8_t*>(get.data()), get.size());
        std::string resp;
        char ch;
        while (::recv(c, &ch, 1, 0) > 0) resp.push_back(ch);
        check(resp.rfind("HTTP/1.1 200", 0) == 0, "http GET 200");
        check(resp.find("<h1>FlowCoin node</h1>") != std::string::npos,
              "http GET serves the dashboard");
        close_socket(c);
        // POST / with a JSON-RPC body -> the RPC response
        check(connect_socket(0x7F000001, 39002, c), "http connect 2");
        const std::string body = R"({"method":"getblockchaininfo","id":1})";
        const std::string post = "POST / HTTP/1.1\r\nContent-Length: " +
                                 std::to_string(body.size()) + "\r\n\r\n" + body;
        send_all(c, reinterpret_cast<const uint8_t*>(post.data()), post.size());
        std::string resp2;
        while (::recv(c, &ch, 1, 0) > 0) resp2.push_back(ch);
        check(resp2.find("\"height\"") != std::string::npos, "http POST JSON-RPC");
        close_socket(c);
        StopRpc();
    }

    if (failures == 0) std::printf("test_rpc: ok\n");
    return failures != 0;
}