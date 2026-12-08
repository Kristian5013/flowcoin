// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// rpc.h — the RPC layer: a hand-rolled JSON (zero deps) + a JSON-RPC server
// over a socket. The node's external interface — 0.1.0's ui role; FlowCoin has
// no Qt, so the interface is RPC: getinfo / getblockchaininfo / listunspent /
// send / getblock / stop. Methods read the node globals (g_chain / g_utxo /
// g_mempool / g_blocks / Nodes() / g_wallet).
#ifndef FLOWCOIN_RPC_H
#define FLOWCOIN_RPC_H

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

/* ---- minimal JSON (hand-rolled; the RPC's request/response) ---- */

struct Json {
    enum Type { Null, Bool, Num, Str, Arr, Obj };
    Type type = Null;
    bool b = false;
    double num = 0;                              // exact for FlowCoin amounts (< 2^53)
    std::string str;
    std::vector<Json> arr;
    std::vector<std::pair<std::string, Json>> obj;   // insertion-ordered

    static Json of_bool(bool v) { Json j; j.type = Bool; j.b = v; return j; }
    static Json of_num(double v) { Json j; j.type = Num; j.num = v; return j; }
    static Json of_str(std::string v) { Json j; j.type = Str; j.str = std::move(v); return j; }
    static Json of_arr() { Json j; j.type = Arr; return j; }
    static Json of_obj() { Json j; j.type = Obj; return j; }

    // object member lookup; nullptr when absent.
    const Json* find(const std::string& k) const;
    // convenience: append to an array / set an object member.
    void add(Json v) { arr.push_back(std::move(v)); }
    void set(const std::string& k, Json v);
};

bool json_parse(const std::string& s, Json& out);   // false on malformed JSON
std::string json_write(const Json& j);              // compact

/* ---- JSON-RPC ---- */

// Handle one JSON-RPC request → a JSON-RPC response (method dispatch). Pure
// (no socket): tests call it directly; the server thread uses it too.
std::string RpcHandle(const std::string& request);

// The RPC server: listen on a port + spawn an accept thread. Each connection
// sends one newline-terminated JSON-RPC request and gets one response back.
// StopRpc stops + joins.
bool StartRpc(uint16_t port);
void StopRpc();

// true while the RPC server is running (the stop method / StopRpc clears it).
bool RpcRunning();

#endif // FLOWCOIN_RPC_H