// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// rpc.cpp — the RPC layer: a hand-rolled JSON (parser + writer), the
// JSON-RPC method dispatch over the node globals, and a socket server (one
// newline-terminated request / response per connection). Zero deps.

#include "rpc.h"

#include "main.h"    // g_chain / g_utxo / g_mempool / g_blocks / txid / block_hash
#include "net.h"     // Nodes() / the socket helpers
#include "wallet.h"  // g_wallet
#include "base58.h"  // base58check_decode (validateaddress)

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <poll.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

/* ---- JSON: public methods ---- */

const Json* Json::find(const std::string& k) const
{
    for (const auto& kv : obj)
        if (kv.first == k) return &kv.second;
    return nullptr;
}

void Json::set(const std::string& k, Json v)
{
    for (auto& kv : obj)
        if (kv.first == k) { kv.second = std::move(v); return; }
    obj.push_back({k, std::move(v)});
}

namespace {

/* ---- JSON parser (recursive descent) ---- */

struct JParser {
    const std::string& s;
    size_t i = 0;
    explicit JParser(const std::string& str) : s(str) {}
    void ws() { while (i < s.size() && (s[i]==' '||s[i]=='\t'||s[i]=='\n'||s[i]=='\r')) i++; }
    bool str_val(std::string& out);
    bool number(double& out);
    bool value(Json& out);
    bool arr_val(Json& out);
    bool obj_val(Json& out);
};

bool JParser::str_val(std::string& out)
{
    if (i >= s.size() || s[i] != '"') return false;
    i++;
    out.clear();
    while (i < s.size() && s[i] != '"') {
        if (s[i] == '\\' && i + 1 < s.size()) {
            i++;
            const char e = s[i++];
            switch (e) {
            case '"': out.push_back('"'); break;
            case '\\': out.push_back('\\'); break;
            case '/': out.push_back('/'); break;
            case 'b': out.push_back('\b'); break;
            case 'f': out.push_back('\f'); break;
            case 'n': out.push_back('\n'); break;
            case 'r': out.push_back('\r'); break;
            case 't': out.push_back('\t'); break;
            case 'u': {
                if (i + 4 > s.size()) return false;
                unsigned cp = 0;
                for (int k = 0; k < 4; k++) {
                    const char h = s[i++];
                    cp <<= 4;
                    if (h >= '0' && h <= '9') cp |= uint8_t(h - '0');
                    else if (h >= 'a' && h <= 'f') cp |= uint8_t(h - 'a' + 10);
                    else if (h >= 'A' && h <= 'F') cp |= uint8_t(h - 'A' + 10);
                    else return false;
                }
                if (cp < 0x80) out.push_back(char(cp));
                else if (cp < 0x800) {
                    out.push_back(char(0xC0 | (cp >> 6)));
                    out.push_back(char(0x80 | (cp & 0x3F)));
                } else {
                    out.push_back(char(0xE0 | (cp >> 12)));
                    out.push_back(char(0x80 | ((cp >> 6) & 0x3F)));
                    out.push_back(char(0x80 | (cp & 0x3F)));
                }
                break;
            }
            default: return false;
            }
        } else {
            out.push_back(s[i++]);
        }
    }
    if (i >= s.size()) return false;
    i++;   // closing quote
    return true;
}

bool JParser::number(double& out)
{
    const char* start = s.c_str() + i;
    char* end = nullptr;
    out = strtod(start, &end);
    if (end == start) return false;
    i += size_t(end - start);
    return true;
}

bool JParser::value(Json& out)
{
    ws();
    if (i >= s.size()) return false;
    const char c = s[i];
    if (c == '{') return obj_val(out);
    if (c == '[') return arr_val(out);
    if (c == '"') { out.type = Json::Str; return str_val(out.str); }
    if (c == 't') { if (s.compare(i, 4, "true") == 0) { i += 4; out.type = Json::Bool; out.b = true; return true; } return false; }
    if (c == 'f') { if (s.compare(i, 5, "false") == 0) { i += 5; out.type = Json::Bool; out.b = false; return true; } return false; }
    if (c == 'n') { if (s.compare(i, 4, "null") == 0) { i += 4; out.type = Json::Null; return true; } return false; }
    if (c == '-' || (c >= '0' && c <= '9')) { out.type = Json::Num; return number(out.num); }
    return false;
}

bool JParser::arr_val(Json& out)
{
    out.type = Json::Arr;
    i++;   // '['
    ws();
    if (i < s.size() && s[i] == ']') { i++; return true; }
    for (;;) {
        Json v;
        if (!value(v)) return false;
        out.arr.push_back(std::move(v));
        ws();
        if (i < s.size() && s[i] == ',') { i++; ws(); continue; }
        if (i < s.size() && s[i] == ']') { i++; return true; }
        return false;
    }
}

bool JParser::obj_val(Json& out)
{
    out.type = Json::Obj;
    i++;   // '{'
    ws();
    if (i < s.size() && s[i] == '}') { i++; return true; }
    for (;;) {
        ws();
        std::string k;
        if (i >= s.size() || s[i] != '"') return false;
        if (!str_val(k)) return false;
        ws();
        if (i >= s.size() || s[i] != ':') return false;
        i++;
        Json v;
        if (!value(v)) return false;
        out.obj.push_back({k, std::move(v)});
        ws();
        if (i < s.size() && s[i] == ',') { i++; continue; }
        if (i < s.size() && s[i] == '}') { i++; return true; }
        return false;
    }
}

/* ---- JSON writer (compact) ---- */

void write_string(std::string& out, const std::string& s)
{
    out.push_back('"');
    for (const char c : s) {
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\b': out += "\\b"; break;
        case '\f': out += "\\f"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (uint8_t(c) < 0x20) {
                char buf[8];
                std::snprintf(buf, sizeof(buf), "\\u%04x", uint8_t(c));
                out += buf;
            } else {
                out.push_back(c);
            }
        }
    }
    out.push_back('"');
}

void write_value(std::string& out, const Json& j)
{
    switch (j.type) {
    case Json::Null: out += "null"; break;
    case Json::Bool: out += j.b ? "true" : "false"; break;
    case Json::Num: {
        char buf[32];
        if (j.num == double(int64_t(j.num)))
            std::snprintf(buf, sizeof(buf), "%lld", (long long)j.num);
        else
            std::snprintf(buf, sizeof(buf), "%g", j.num);
        out += buf;
        break;
    }
    case Json::Str: write_string(out, j.str); break;
    case Json::Arr:
        out.push_back('[');
        for (size_t k = 0; k < j.arr.size(); k++) {
            if (k) out.push_back(',');
            write_value(out, j.arr[k]);
        }
        out.push_back(']');
        break;
    case Json::Obj:
        out.push_back('{');
        for (size_t k = 0; k < j.obj.size(); k++) {
            if (k) out.push_back(',');
            write_string(out, j.obj[k].first);
            out.push_back(':');
            write_value(out, j.obj[k].second);
        }
        out.push_back('}');
        break;
    }
}

/* ---- hex helpers (Uint256 <-> hex) ---- */

std::string hex_of(const Uint256& u)
{
    static const char H[] = "0123456789abcdef";
    std::string s;
    s.reserve(64);
    for (int i = 31; i >= 0; i--) { s += H[u.b[i] >> 4]; s += H[u.b[i] & 15]; }
    return s;
}

std::string hex_of_bytes(const std::vector<uint8_t>& v)
{
    static const char H[] = "0123456789abcdef";
    std::string s;
    s.reserve(v.size() * 2);
    for (const uint8_t b : v) { s += H[b >> 4]; s += H[b & 15]; }
    return s;
}

bool unhex(const std::string& h, Uint256& u)
{
    if (h.size() != 64) return false;
    const auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (int i = 0; i < 32; i++) {
        const int hi = nib(h[2 * i]), lo = nib(h[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        u.b[31 - i] = uint8_t((hi << 4) | lo);
    }
    return true;
}

/* ---- the RPC server state ---- */

std::atomic<bool> g_rpc_run{false};
int g_rpc_listen_fd = -1;
std::thread g_rpc_thread;

// Read a newline-terminated line from fd (byte-wise). False on a hard error.
bool recv_line(int fd, std::string& out)
{
    out.clear();
    for (;;) {
        char c;
        const ssize_t n = ::recv(fd, &c, 1, 0);
        if (n <= 0) return !out.empty();   // EOF: a line is usable if we got one
        if (c == '\n') return true;
        out.push_back(c);
        if (out.size() > 65536) return false;   // runaway guard
    }
}

} // namespace

bool json_parse(const std::string& s, Json& out)
{
    JParser p(s);
    if (!p.value(out)) return false;
    p.ws();
    return p.i == s.size();   // no trailing garbage
}

std::string json_write(const Json& j)
{
    std::string out;
    write_value(out, j);
    return out;
}

/* ---- the method dispatch ---- */

std::string RpcHandle(const std::string& request)
{
    Json req;
    if (!json_parse(request, req)) {
        Json e = Json::of_obj();
        e.set("message", Json::of_str("parse error"));
        Json resp = Json::of_obj();
        resp.set("error", e);
        resp.set("id", Json::of_num(-1));
        return json_write(resp);
    }
    const Json* jm = req.find("method");
    const Json* ji = req.find("id");
    const Json* jp = req.find("params");
    const std::string method = (jm && jm->type == Json::Str) ? jm->str : std::string();
    const std::vector<Json>* params =
        (jp && jp->type == Json::Arr) ? &jp->arr : nullptr;

    auto param_str = [&](size_t k) -> std::string {
        if (params && k < params->size() && (*params)[k].type == Json::Str)
            return (*params)[k].str;
        return {};
    };
    auto param_num = [&](size_t k) -> double {
        if (params && k < params->size() && (*params)[k].type == Json::Num)
            return (*params)[k].num;
        return 0;
    };

    Json result;
    bool ok = true;
    std::string err;

    if (method == "getinfo") {
        result = Json::of_obj();
        result.set("version", Json::of_num(1));
        result.set("height", Json::of_num(double(g_chain.height)));
        result.set("tip", Json::of_str(hex_of(g_chain.tip)));
        result.set("utxo_count", Json::of_num(double(g_utxo.size())));
        result.set("mempool_count", Json::of_num(double(g_mempool.size())));
        result.set("connections", Json::of_num(double(Nodes().Size())));
        result.set("wallet_keys", Json::of_num(double(g_wallet.Size())));
        result.set("wallet_balance", Json::of_num(double(g_wallet.Balance(g_utxo))));
    } else if (method == "getblockchaininfo") {
        result = Json::of_obj();
        result.set("chain", Json::of_str("main"));
        result.set("height", Json::of_num(double(g_chain.height)));
        result.set("tip", Json::of_str(hex_of(g_chain.tip)));
        result.set("blocks", Json::of_num(double(g_blocks.size())));
    } else if (method == "listunspent") {
        result = Json::of_arr();
        for (const auto& kv : g_utxo.map) {
            if (g_wallet.owner_of(kv.second.scriptPubKey).is_zero()) continue;
            Json u = Json::of_obj();
            u.set("txid", Json::of_str(hex_of(kv.first.txid)));
            u.set("vout", Json::of_num(double(kv.first.vout)));
            u.set("amount", Json::of_num(double(kv.second.amount)));
            result.add(std::move(u));
        }
    } else if (method == "send") {
        Uint256 to_pk;
        if (!unhex(param_str(0), to_pk)) {
            ok = false; err = "bad recipient pk";
        } else {
            Tx tx;
            if (!g_wallet.Send(g_utxo, to_pk, int64_t(param_num(1)), tx)) {
                ok = false; err = "send failed (insufficient?)";
            } else {
                result = Json::of_obj();
                result.set("txid", Json::of_str(hex_of(txid(tx))));
            }
        }
    } else if (method == "getblock") {
        Uint256 bh;
        if (!unhex(param_str(0), bh)) {
            ok = false; err = "bad block hash";
        } else {
            auto it = g_blocks.find(bh);
            if (it == g_blocks.end()) {
                ok = false; err = "block not found";
            } else {
                const Block& b = it->second;
                result = Json::of_obj();
                result.set("hash", Json::of_str(hex_of(block_hash(b.header))));
                result.set("time", Json::of_num(double(b.header.time)));
                result.set("bits", Json::of_num(double(b.header.bits)));
                result.set("ntx", Json::of_num(double(b.txs.size())));
                Json txids = Json::of_arr();
                for (const Tx& t : b.txs) txids.add(Json::of_str(hex_of(txid(t))));
                result.set("txids", txids);
            }
        }
    } else if (method == "stop") {
        result = Json::of_bool(true);
        g_rpc_run = false;   // the server loop exits after this request
    } else if (method == "getnewaddress") {
        // the wallet's P2PKH receive address (its first key)
        if (g_wallet.keys.empty()) {
            ok = false; err = "wallet has no keys";
        } else {
            result = Json::of_str(address_p2pkh(g_wallet.keys.begin()->first));
        }
    } else if (method == "setlabel") {
        g_wallet.SetLabel(param_str(0), param_str(1));   // params: [address, label]
        result = Json::of_bool(true);
    } else if (method == "getlabel") {
        result = Json::of_str(g_wallet.GetLabel(param_str(0)));
    } else if (method == "listaddresses") {
        result = Json::of_arr();
        for (const auto& kv : g_wallet.keys) {
            const std::string addr = address_p2pkh(kv.first);
            Json e = Json::of_obj();
            e.set("address", Json::of_str(addr));
            e.set("label", Json::of_str(g_wallet.GetLabel(addr)));
            result.add(std::move(e));
        }
    } else if (method == "listtransactions") {
        result = Json::of_arr();
        for (const TxHistory& e : g_wallet.history) {
            Json t = Json::of_obj();
            t.set("txid", Json::of_str(hex_of(e.txid)));
            t.set("amount", Json::of_num(double(e.amount)));
            t.set("time", Json::of_num(double(e.time)));
            result.add(std::move(t));
        }
    } else if (method == "generatetoaddress") {
        // params: [n, recipient_pk_hex] — the node mines n coinbase blocks
        const uint64_t n = uint64_t(param_num(0));
        Uint256 pk;
        if (!unhex(param_str(1), pk)) {
            ok = false; err = "bad recipient pk";
        } else {
            std::vector<Uint256> hashes;
            if (!GenerateToAddress(n, pk, hashes)) {
                ok = false; err = "generate failed";
            } else {
                result = Json::of_arr();
                for (const Uint256& h : hashes) result.add(Json::of_str(hex_of(h)));
            }
        }
    } else if (method == "estimatesmartfee") {
        // the wallet's fee rate (satoshi per byte) — v1: a flat rate
        result = Json::of_num(double(FEE_SAT_PER_BYTE));
    } else if (method == "gettxout") {
        // params: [txid_hex, vout] — the utxo at an outpoint, or null
        Uint256 txid;
        const uint32_t vout = uint32_t(param_num(1));
        TxOut o;
        if (!unhex(param_str(0), txid)) {
            ok = false; err = "bad txid";
        } else if (g_utxo.get(OutPoint{txid, vout}, o)) {
            result = Json::of_obj();
            result.set("amount", Json::of_num(double(o.amount)));
            result.set("scriptPubKey", Json::of_str(hex_of_bytes(o.scriptPubKey)));
        } else {
            result = Json();   // null — unspent or missing
        }
    } else if (method == "validateaddress") {
        // params: [address] — is it a valid Base58Check address?
        std::vector<uint8_t> payload;
        const bool valid = base58check_decode(param_str(0), payload);
        result = Json::of_obj();
        result.set("isvalid", Json::of_bool(valid));
        if (valid) result.set("payload", Json::of_str(hex_of_bytes(payload)));
    } else if (method == "getconnectioncount") {
        result = Json::of_num(double(Nodes().Size()));
    } else if (method == "ping") {
        result = Json::of_bool(true);
    } else {
        ok = false; err = "method not found";
    }

    Json resp = Json::of_obj();
    if (ok) {
        resp.set("result", result);
    } else {
        Json e = Json::of_obj();
        e.set("message", Json::of_str(err));
        resp.set("error", e);
    }
    if (ji) resp.set("id", *ji);
    return json_write(resp);
}

/* ---- the server ---- */

// A server-rendered HTML dashboard of the node state (meta-refresh keeps it
// live). Zero deps — plain HTML, no JS framework.
std::string DashboardHtml()
{
    std::string h;
    h += "<!doctype html><html><head><meta charset='utf-8'>";
    h += "<meta http-equiv='refresh' content='5'><title>FlowCoin node</title>";
    h += "<style>body{font-family:monospace;background:#111;color:#eee;margin:2em}"
         "h1{color:#7cf}.row{margin:.3em 0}</style></head><body>";
    h += "<h1>FlowCoin node</h1>";
    h += "<div class='row'>height: " + std::to_string(g_chain.height) + "</div>";
    h += "<div class='row'>tip: " + hex_of(g_chain.tip) + "</div>";
    h += "<div class='row'>utxo: " + std::to_string(g_utxo.size()) + "</div>";
    h += "<div class='row'>mempool: " + std::to_string(g_mempool.size()) + "</div>";
    h += "<div class='row'>peers: " + std::to_string(Nodes().Size()) + "</div>";
    h += "<div class='row'>blocks: " + std::to_string(g_blocks.size()) + "</div>";
    if (!g_wallet.keys.empty()) {
        h += "<div class='row'>wallet keys: " + std::to_string(g_wallet.Size()) + "</div>";
        h += "<div class='row'>balance: " + std::to_string(g_wallet.Balance(g_utxo)) + "</div>";
        h += "<div class='row'>address: " + address_p2pkh(g_wallet.keys.begin()->first) + "</div>";
    }
    h += "</body></html>";
    return h;
}

// ServeHttp: handle one HTTP request on the socket. GET -> the dashboard;
// POST with a JSON-RPC body -> the RPC response. Reads the headers (for
// Content-Length) + the body, then writes one HTTP/1.1 response. The flc rpc
// client (raw JSON-RPC, no HTTP verb) is handled by the caller instead.
void ServeHttp(int sock, const std::string& request_line)
{
    size_t content_length = 0;
    for (;;) {
        std::string hline;
        if (!recv_line(sock, hline)) break;
        while (!hline.empty() && (hline.back() == '\r' || hline.back() == '\n'))
            hline.pop_back();
        if (hline.empty()) break;                       // blank line = end of headers
        if (hline.rfind("Content-Length:", 0) == 0)
            content_length = size_t(strtoul(hline.c_str() + 15, nullptr, 10));
    }
    std::string body;
    if (content_length > 0) {
        body.resize(content_length);
        recv_all(sock, reinterpret_cast<uint8_t*>(body.data()), content_length);
    }
    std::string resp_body, ctype;
    if (request_line.rfind("GET ", 0) == 0) {
        resp_body = DashboardHtml();
        ctype = "text/html";
    } else {
        resp_body = RpcHandle(body);
        ctype = "application/json";
    }
    std::string out = "HTTP/1.1 200 OK\r\nContent-Type: " + ctype +
                      "\r\nContent-Length: " + std::to_string(resp_body.size()) +
                      "\r\nConnection: close\r\n\r\n" + resp_body;
    send_all(sock, reinterpret_cast<const uint8_t*>(out.data()), out.size());
}

bool StartRpc(uint16_t port)
{
    if (g_rpc_run.load()) return false;
    if (!listen_socket(port, g_rpc_listen_fd)) return false;
    g_rpc_run = true;
    g_rpc_thread = std::thread([]() {
        while (g_rpc_run.load()) {
            pollfd pfd{g_rpc_listen_fd, POLLIN, 0};
            if (poll(&pfd, 1, 100) <= 0) continue;
            int sock;
            if (!accept_socket(g_rpc_listen_fd, sock)) continue;
            std::string req;
            if (recv_line(sock, req)) {
                if (req.rfind("GET ", 0) == 0 || req.rfind("POST ", 0) == 0) {
                    ServeHttp(sock, req);               // HTTP (browser / fetch)
                } else {
                    std::string out = RpcHandle(req);   // raw JSON-RPC (flc rpc)
                    out.push_back('\n');
                    send_all(sock, reinterpret_cast<const uint8_t*>(out.data()), out.size());
                }
            }
            close_socket(sock);
        }
    });
    return true;
}

void StopRpc()
{
    g_rpc_run = false;
    if (g_rpc_thread.joinable()) g_rpc_thread.join();
    close_socket(g_rpc_listen_fd);
    g_rpc_listen_fd = -1;
}

bool RpcRunning() { return g_rpc_run.load(); }