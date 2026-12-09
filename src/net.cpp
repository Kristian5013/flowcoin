// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// net.cpp — the P2P layer: message framing, sockets, CNode,
// addrman/registry, relay, the threaded driver, dispatch, outbound
// connect, inventory. ML-KEM (the session transport crypto) lives in
// src/ml-kem-768/; the ledger and consensus in main.h/main.cpp.

#include "net.h"
#include "main.h"
#include "db.h"    // node persistence hook (NodeDataDir / *NodeStateDB)
#include "script.h" // ScriptP2PK (mining coinbase outputs)

#include <algorithm>
#include <arpa/inet.h>
#include <chrono>
#include <cstring>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

/* ---- P2P message layer (CMessageHeader / CInv framing) ---- */

std::vector<uint8_t> header_serialize(const MessageHeader& h)
{
    Writer w;
    w.bytes(h.magic, 4);
    w.bytes(reinterpret_cast<const uint8_t*>(h.command), MESSAGE_COMMAND_SIZE);
    w.u32le(h.length);
    return w.buf;
}

bool header_parse(MessageHeader& h, Reader& r)
{
    const std::span<const uint8_t> magic = r.bytes(4);
    std::memcpy(h.magic, magic.data(), 4);
    const std::span<const uint8_t> cmd = r.bytes(MESSAGE_COMMAND_SIZE);
    std::memcpy(h.command, cmd.data(), MESSAGE_COMMAND_SIZE);
    h.length = r.u32le();
    return true;
}

std::vector<uint8_t> inv_serialize(const CInv& inv)
{
    Writer w;
    w.u32le(uint32_t(inv.type));
    w.bytes(inv.hash.b, 32);
    return w.buf;
}

bool inv_parse(CInv& inv, Reader& r)
{
    inv.type = int32_t(r.u32le());
    const std::span<const uint8_t> h = r.bytes(32);
    std::memcpy(inv.hash.b, h.data(), 32);
    return true;
}

std::vector<uint8_t> message_serialize(const Message& m)
{
    MessageHeader h;
    std::memcpy(h.magic, MESSAGE_START, 4);
    std::memset(h.command, 0, MESSAGE_COMMAND_SIZE);
    const size_t n = m.command.size() < MESSAGE_COMMAND_SIZE
                           ? m.command.size()
                           : MESSAGE_COMMAND_SIZE;
    std::memcpy(h.command, m.command.data(), n);
    h.length = uint32_t(m.payload.size());
    std::vector<uint8_t> out = header_serialize(h);
    out.insert(out.end(), m.payload.begin(), m.payload.end());
    return out;
}

bool message_parse(Message& m, Reader& r)
{
    MessageHeader h;
    if (!header_parse(h, r)) return false;
    if (std::memcmp(h.magic, MESSAGE_START, 4) != 0) return false;
    size_t n = 0;
    while (n < MESSAGE_COMMAND_SIZE && h.command[n]) n++;
    m.command.assign(h.command, n);
    m.payload.resize(h.length);
    if (h.length) {
        const std::span<const uint8_t> p = r.bytes(h.length);
        std::memcpy(m.payload.data(), p.data(), h.length);
    }
    return true;
}

std::vector<uint8_t> header_list_serialize(const std::vector<BlockHeader>& hs)
{
    Writer w;
    w.varuint(hs.size());
    for (const BlockHeader& h : hs) {
        const std::vector<uint8_t> s = header_serialize(h);
        w.bytes(s.data(), s.size());
    }
    return w.buf;
}

bool header_list_parse(std::vector<BlockHeader>& hs, Reader& r)
{
    hs.clear();
    const uint64_t n = r.varuint();
    for (uint64_t i = 0; i < n; i++) {
        BlockHeader h;
        header_deserialize(h, r);
        hs.push_back(h);
    }
    return true;
}

/* ---- P2P part 2: sockets + CNode + handshake ---- */

bool connect_socket(uint32_t ip, uint16_t port, int& sock_out)
{
    const int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return false;
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(ip);
    if (connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        close(fd);
        return false;
    }
    sock_out = fd;
    return true;
}

bool listen_socket(uint16_t port, int& listen_fd)
{
    const int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return false;
    const int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        close(fd);
        return false;
    }
    if (listen(fd, 4) < 0) {
        close(fd);
        return false;
    }
    listen_fd = fd;
    return true;
}

bool accept_socket(int listen_fd, int& sock_out)
{
    const int fd = accept(listen_fd, nullptr, nullptr);
    if (fd < 0) return false;
    sock_out = fd;
    return true;
}

bool socket_pair(int& a, int& b)
{
    int fds[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) < 0) return false;
    a = fds[0];
    b = fds[1];
    return true;
}

bool send_all(int fd, const uint8_t* data, size_t len)
{
    size_t off = 0;
    while (off < len) {
        const ssize_t w = send(fd, data + off, len - off, 0);
        if (w <= 0) return false;
        off += size_t(w);
    }
    return true;
}

bool recv_all(int fd, uint8_t* buf, size_t len)
{
    size_t off = 0;
    while (off < len) {
        const ssize_t rd = recv(fd, buf + off, len - off, 0);
        if (rd <= 0) return false;
        off += size_t(rd);
    }
    return true;
}

void close_socket(int fd)
{
    if (fd >= 0) close(fd);
}

bool node_send(CNode& n, const Message& m)
{
    const std::vector<uint8_t> bytes = message_serialize(m);
    return send_all(n.sock, bytes.data(), bytes.size());
}

bool node_recv(CNode& n, Message& m)
{
    uint8_t hdr[20];
    if (!recv_all(n.sock, hdr, sizeof(hdr))) return false;
    MessageHeader h;
    Reader hr(hdr, hdr + sizeof(hdr));
    if (!header_parse(h, hr)) return false;
    if (std::memcmp(h.magic, MESSAGE_START, 4) != 0) return false;
    size_t cn = 0;
    while (cn < MESSAGE_COMMAND_SIZE && h.command[cn]) cn++;
    m.command.assign(h.command, cn);
    m.payload.resize(h.length);
    if (h.length && !recv_all(n.sock, m.payload.data(), h.length)) return false;
    return true;
}

bool node_send_version(CNode& n, uint32_t proto, uint64_t nonce)
{
    Message m;
    m.command = "version";
    Writer w;
    w.u32le(proto);
    w.u64le(nonce);
    m.payload = w.buf;
    n.sent_version = node_send(n, m);
    return n.sent_version;
}

bool node_recv_version(CNode& n, uint32_t& proto, uint64_t& nonce)
{
    Message m;
    if (!node_recv(n, m) || m.command != "version") return false;
    Reader r(m.payload);
    proto = r.u32le();
    nonce = r.u64le();
    n.recv_version = true;
    return true;
}

bool node_send_verack(CNode& n)
{
    Message m;
    m.command = "verack";
    n.sent_verack = node_send(n, m);
    return n.sent_verack;
}

bool node_recv_verack(CNode& n)
{
    Message m;
    if (!node_recv(n, m) || m.command != "verack") return false;
    n.recv_verack = true;
    return true;
}

/* ---- P2P part 3: addrman + node registry + relay + threaded driver ---- */

bool AddrMan::AddAddress(const CAddress& a)
{
    for (const CAddress& x : addrs)
        if (x.ip == a.ip && x.port == a.port) return false;
    addrs.push_back(a);
    return true;
}

void NodeRegistry::Add(CNode&& n)
{
    std::lock_guard<std::mutex> lk(cs);
    nodes.push_back(std::move(n));
}

bool NodeRegistry::Remove(int sock)
{
    std::lock_guard<std::mutex> lk(cs);
    for (auto it = nodes.begin(); it != nodes.end(); ++it)
        if (it->sock == sock) {
            nodes.erase(it);
            return true;
        }
    return false;
}

size_t NodeRegistry::Size() const
{
    std::lock_guard<std::mutex> lk(cs);
    return nodes.size();
}

void NodeRegistry::RelayInventory(const CInv& inv)
{
    Message m;
    m.command = "inv";
    m.payload = inv_serialize(inv);
    std::lock_guard<std::mutex> lk(cs);
    for (CNode& n : nodes)
        node_send(n, m); // best-effort; a dead peer just fails its send
}

void NodeRegistry::Clear()
{
    std::lock_guard<std::mutex> lk(cs);
    for (CNode& n : nodes) close_socket(n.sock);
    nodes.clear();
}

static NodeRegistry g_nodes;
static AddrMan g_addrman;
static int g_listen_fd = -1;
static std::thread g_accept_thread;
static std::thread g_message_thread;
static std::atomic<bool> g_running{false};

NodeRegistry& Nodes() { return g_nodes; }
AddrMan& Addresses() { return g_addrman; }

bool StartNode(uint16_t port)
{
    if (g_running.load()) return false;
    if (!NodeDataDir().empty()) LoadNodeStateDB(NodeDataDir()); // restore prior state
    if (!listen_socket(port, g_listen_fd)) return false;
    g_running = true;
    g_accept_thread = std::thread([]() {
        while (g_running.load()) {
            pollfd pfd{g_listen_fd, POLLIN, 0};
            if (poll(&pfd, 1, 100) > 0) {
                int sock;
                if (accept_socket(g_listen_fd, sock)) {
                    CNode n;
                    n.sock = sock;
                    n.inbound = true;
                    node_send_version(n, 1, 0); // announce ourselves
                    g_nodes.Add(std::move(n));
                }
            }
        }
    });
    g_message_thread = std::thread([]() {
        while (g_running.load()) {
            std::vector<int> socks;
            {
                std::lock_guard<std::mutex> lk(g_nodes.cs);
                socks.reserve(g_nodes.nodes.size());
                for (const CNode& n : g_nodes.nodes) socks.push_back(n.sock);
            }
            if (socks.empty()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
                continue;
            }
            std::vector<pollfd> pf(socks.size());
            for (size_t i = 0; i < socks.size(); i++) {
                pf[i].fd = socks[i];
                pf[i].events = POLLIN;
                pf[i].revents = 0;
            }
            if (poll(pf.data(), pf.size(), 100) <= 0) continue;
            for (size_t i = 0; i < pf.size(); i++) {
                if (!(pf[i].revents & POLLIN)) continue;
                CNode* n = g_nodes.FindBySock(socks[i]);
                if (!n) continue;
                Message m;
                if (node_recv(*n, m)) ProcessMessage(*n, m);
            }
        }
    });
    return true;
}

void StopNode()
{
    g_running = false;
    if (g_accept_thread.joinable()) g_accept_thread.join();
    if (g_message_thread.joinable()) g_message_thread.join();
    close_socket(g_listen_fd);
    g_listen_fd = -1;
    g_nodes.Clear();
    if (!NodeDataDir().empty()) SaveNodeStateDB(NodeDataDir()); // persist for the next run
}

/* ---- P2P part 3b: dispatch + outbound connect ---- */

CNode* NodeRegistry::FindBySock(int sock)
{
    std::lock_guard<std::mutex> lk(cs);
    for (auto& n : nodes)
        if (n.sock == sock) return &n;
    return nullptr;
}

std::vector<uint8_t> inv_list_serialize(const std::vector<CInv>& invs)
{
    Writer w;
    w.varuint(invs.size());
    for (const CInv& inv : invs) {
        const std::vector<uint8_t> s = inv_serialize(inv);
        w.bytes(s.data(), s.size());
    }
    return w.buf;
}

bool inv_list_parse(std::vector<CInv>& invs, Reader& r)
{
    const uint64_t n = r.varuint();
    invs.clear();
    for (uint64_t i = 0; i < n; i++) {
        CInv inv;
        if (!inv_parse(inv, r)) return false;
        invs.push_back(inv);
    }
    return true;
}

bool ProcessMessage(CNode& n, const Message& m)
{
    if (m.command == "version") {
        return node_send_verack(n);
    }
    if (m.command == "verack") {
        n.recv_verack = true;
        return true;
    }
    if (m.command == "ping") {
        Message pong;
        pong.command = "pong";
        pong.payload = m.payload;
        return node_send(n, pong);
    }
    if (m.command == "pong") {
        return true;
    }
    if (m.command == "tx") {
        Tx tx;
        Reader r(m.payload);
        tx_deserialize(tx, r, true);
        std::vector<OutPoint> spent;
        if (!validate_tx(tx, utxo_as_get, &g_utxo, spent)) return false;
        if (!g_mempool.add(tx, g_utxo)) return false;
        const Uint256 id = txid(tx);
        g_known.insert(id);
        Nodes().RelayInventory(CInv{INV_TX, id});
        return true;
    }
    if (m.command == "block") {
        Block b;
        Reader r(m.payload);
        block_deserialize(b, r);
        if (!validate_block(b, utxo_as_get, &g_utxo)) return false;
        if (!g_chain.connect(b, g_chain.tip, g_utxo)) return false;
        const Uint256 bh = block_hash(b.header);
        g_blocks[bh] = b;
        g_known.insert(bh);
        Nodes().RelayInventory(CInv{INV_BLOCK, bh});
        return true;
    }
    if (m.command == "headers") {
        // headers-first sync: validate the peer's header chain (links + PoW),
        // then request the blocks we don't have — they come back as "block"
        // and connect in order.
        std::vector<BlockHeader> hs;
        Reader r(m.payload);
        if (!header_list_parse(hs, r)) return false;
        for (size_t i = 0; i < hs.size(); i++) {
            if (i > 0 && !hs[i].prev.equal(block_hash(hs[i - 1]))) return false;
            if (!pow_ok(block_hash(hs[i]), hs[i].bits)) return false;
        }
        std::vector<CInv> want;
        for (const BlockHeader& h : hs) {
            const Uint256 bh = block_hash(h);
            if (!g_blocks.count(bh)) want.push_back(CInv{INV_BLOCK, bh});
        }
        if (want.empty()) return true;
        Message gd;
        gd.command = "getdata";
        gd.payload = inv_list_serialize(want);
        return node_send(n, gd);
    }
    if (m.command == "getheaders") {
        // the peer wants OUR headers: parse the requested count (0 = all),
        // walk our chain (g_chain.tip back through g_blocks), and answer with
        // a header list — this makes the node a sync source, not just a client.
        Reader r(m.payload);
        const uint64_t want = r.empty() ? 0 : r.varuint();
        std::vector<BlockHeader> hs;          // collected tip -> genesis
        Uint256 cur = g_chain.tip;
        while (!cur.is_zero()) {
            auto it = g_blocks.find(cur);
            if (it == g_blocks.end()) break;
            hs.push_back(it->second.header);
            cur = it->second.header.prev;
        }
        std::reverse(hs.begin(), hs.end());   // -> genesis -> tip (wire order)
        if (want > 0 && hs.size() > want)
            hs.erase(hs.begin(), hs.end() - want);   // keep the most recent
        Message hdrs;
        hdrs.command = "headers";
        hdrs.payload = header_list_serialize(hs);
        return node_send(n, hdrs);
    }
    if (m.command == "inv") {
        // peer announces inventory: request what we don't already hold
        std::vector<CInv> invs;
        Reader r(m.payload);
        inv_list_parse(invs, r);
        std::vector<CInv> want;
        for (const CInv& inv : invs) {
            if (g_known.count(inv.hash)) continue;
            g_known.insert(inv.hash);
            want.push_back(inv);
        }
        if (want.empty()) return true;
        Message gd;
        gd.command = "getdata";
        gd.payload = inv_list_serialize(want);
        return node_send(n, gd);
    }
    if (m.command == "getdata") {
        // peer requests inventory: serve what we have
        std::vector<CInv> invs;
        Reader r(m.payload);
        inv_list_parse(invs, r);
        for (const CInv& inv : invs) {
            if (inv.type == INV_TX) {
                for (const Tx& tx : g_mempool.pool) {
                    if (txid(tx).equal(inv.hash)) {
                        Message t;
                        t.command = "tx";
                        t.payload = tx_serialize(tx, true);
                        node_send(n, t);
                        break;
                    }
                }
            } else if (inv.type == INV_BLOCK) {
                const auto it = g_blocks.find(inv.hash);
                if (it != g_blocks.end()) {
                    Message b;
                    b.command = "block";
                    b.payload = block_serialize(it->second);
                    node_send(n, b);
                }
            }
        }
        return true;
    }
    return true;
}

bool SyncFromPeer(CNode& n)
{
    Message gh;
    gh.command = "getheaders";
    Writer w;
    w.varuint(0);   // 0 = the peer's default header count
    gh.payload = w.buf;
    return node_send(n, gh);
}

bool ConnectNode(const CAddress& a)
{
    int sock;
    if (!connect_socket(a.ip, a.port, sock)) return false;
    CNode n;
    n.sock = sock;
    n.ip = a.ip;
    n.port = a.port;
    n.inbound = false;
    if (!node_send_version(n, 1, 0)) {
        close_socket(sock);
        return false;
    }
    uint32_t proto;
    uint64_t peer_nonce;
    if (!node_recv_version(n, proto, peer_nonce)) {
        close_socket(sock);
        return false;
    }
    if (!node_send_verack(n)) {
        close_socket(sock);
        return false;
    }
    if (!node_recv_verack(n)) {
        close_socket(sock);
        return false;
    }
    SyncFromPeer(n);          // request the peer's headers (headers-first sync)
    Nodes().Add(std::move(n));
    return true;
}

/* ---- node mining (coinbase blocks; v1 coinbase-only) ---- */

namespace {
// Build + PoW-solve a block to pk: the coinbase (subsidy(height) to pk) plus
// the mempool txs that validate against the current utxo (greedy, invalid ones
// skipped), up to MAX_BLOCK_SIZE. The confirmed mempool txs come back in
// `confirmed` so the caller can drop them from the pool.
bool mine_block(const Uint256& pk, Block& out, std::vector<Tx>& confirmed)
{
    out = Block{};
    out.header.version = 1;
    out.header.prev = g_chain.tip;
    out.header.time = GENESIS_TIME + 600u * uint32_t(g_chain.height);
    out.header.bits = 0x1F00FFFFu;   // easy target (flc mine's default)
    Tx cb;
    cb.version = 1;
    cb.locktime = uint32_t(g_chain.height);
    TxIn in;
    in.prev = OutPoint{};
    in.scriptSig.clear();
    cb.vin.push_back(in);
    TxOut o;
    o.amount = subsidy(g_chain.height);
    o.scriptPubKey = ScriptP2PK(pk);
    cb.vout.push_back(o);
    out.txs.push_back(cb);

    // greedily confirm mempool txs that validate (double-spend ledger `spent`)
    size_t block_size = block_serialize(out).size();
    std::vector<OutPoint> spent;
    for (const Tx& tx : g_mempool.pool) {
        if (block_size >= MAX_BLOCK_SIZE) break;
        std::vector<OutPoint> probe = spent;
        if (!validate_tx(tx, utxo_as_get, &g_utxo, probe)) continue;  // invalid -> skip
        out.txs.push_back(tx);
        spent.swap(probe);
        confirmed.push_back(tx);
        block_size += tx_serialize(tx, true).size();
    }

    std::vector<Uint256> txids;
    for (const Tx& tx : out.txs) txids.push_back(txid(tx));
    out.header.merkle = merkle_root(txids);
    const Uint256 target = target_from_bits(out.header.bits);
    for (uint64_t nn = 0; nn < (1ull << 24); nn++) {
        out.header.nonce = uint32_t(nn);
        if (block_hash(out.header) <= target) return true;
    }
    return false;
}
} // namespace

bool GenerateToAddress(uint64_t n, const Uint256& pk, std::vector<Uint256>& hashes)
{
    hashes.clear();
    for (uint64_t i = 0; i < n; i++) {
        Block blk;
        std::vector<Tx> confirmed;
        if (!mine_block(pk, blk, confirmed)) return false;
        if (!g_chain.connect(blk, blk.header.prev, g_utxo)) return false;
        const Uint256 bh = block_hash(blk.header);
        g_blocks[bh] = blk;
        g_known.insert(bh);
        Nodes().RelayInventory(CInv{INV_BLOCK, bh});
        for (const Tx& tx : confirmed) g_mempool.remove(txid(tx));  // confirmed
        hashes.push_back(bh);
    }
    return true;
}