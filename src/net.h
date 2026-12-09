// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// net.h — the P2P layer: message framing (CMessageHeader / CInv),
// sockets, CNode + handshake, addrman + node registry + relay, the
// threaded driver, dispatch, outbound connect, inventory. ML-KEM (the
// session transport crypto) lives in src/ml-kem-768/; the ledger and
// consensus in main.h/main.cpp.

#ifndef FLOWCOIN_NET_H
#define FLOWCOIN_NET_H

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "serialize.h" // Reader
#include "uint256.h"   // Uint256 (CInv hash)

/* ---- P2P message layer (CMessageHeader / CInv framing) ---- */

// Message start (magic): 4 bytes, unlikely to occur in normal data. FlowCoin
// picks its own. TENTATIVE — pin with Kristian.
static constexpr uint8_t MESSAGE_START[4] = {0x46, 0x4c, 0x43, 0x31}; // "FLC1"

// Command strings: ≤ 12 chars, NUL-padded.
static constexpr int MESSAGE_COMMAND_SIZE = 12;

// Message header (20 B on the wire): magic(4) ‖ command(12, NUL-padded) ‖
// length(u32 LE) = payload byte count.
struct MessageHeader {
    uint8_t magic[4];
    char command[MESSAGE_COMMAND_SIZE];
    uint32_t length;
};

// Inventory: type + hash.
static constexpr int32_t INV_TX = 1;
static constexpr int32_t INV_BLOCK = 2;
struct CInv {
    int32_t type;
    Uint256 hash;
};

// A message = header ‖ payload.
struct Message {
    std::string command; // ≤ 12 chars
    std::vector<uint8_t> payload;
};

// Wire framing. header = 20 B; inv = type(i32 LE) ‖ hash(32) = 36 B;
// message = header(length = payload.size()) ‖ payload.
std::vector<uint8_t> header_serialize(const MessageHeader& h);
bool header_parse(MessageHeader& h, Reader& r);
std::vector<uint8_t> inv_serialize(const CInv& inv);
bool inv_parse(CInv& inv, Reader& r);
std::vector<uint8_t> message_serialize(const Message& m);
bool message_parse(Message& m, Reader& r);

// Header-list framing (the "headers" message): varuint count || header_serialize
// (80 B) per header — headers-first sync carries headers before the blocks.
struct BlockHeader;   // main.h (the ledger); forward-declared so net.h stays light
std::vector<uint8_t> header_list_serialize(const std::vector<BlockHeader>& hs);
bool header_list_parse(std::vector<BlockHeader>& hs, Reader& r);

/* ---- P2P part 2: sockets + CNode + handshake ---- */

// A peer connection: a socket fd + address + handshake state. Framed message
// I/O goes through node_send / node_recv (part 1 framing over the socket).
struct CNode {
    int sock = -1;          // socket fd (-1 = none)
    uint32_t ip = 0;        // peer address (informational)
    uint16_t port = 0;
    bool inbound = false;   // accepted (true) vs dialed (false)
    // version/verack handshake state:
    bool sent_version = false;
    bool recv_version = false;
    bool sent_verack = false;
    bool recv_verack = false;
};

// POSIX sockets. send_all / recv_all loop over partial I/O.
bool connect_socket(uint32_t ip, uint16_t port, int& sock_out);
bool listen_socket(uint16_t port, int& listen_fd);
bool accept_socket(int listen_fd, int& sock_out);
bool socket_pair(int& a, int& b); // connected pair (tests / localhost)
bool send_all(int fd, const uint8_t* data, size_t len);
bool recv_all(int fd, uint8_t* buf, size_t len);
void close_socket(int fd);

// Framed message I/O over a CNode's socket.
bool node_send(CNode& n, const Message& m);
bool node_recv(CNode& n, Message& m);

// version/verack handshake primitives (the threaded driver is part 3).
// version payload = u32 protocol version + u64 nonce.
bool node_send_version(CNode& n, uint32_t proto, uint64_t nonce);
bool node_recv_version(CNode& n, uint32_t& proto, uint64_t& nonce);
bool node_send_verack(CNode& n);
bool node_recv_verack(CNode& n);

/* ---- P2P part 3: addrman + node registry + relay + threaded driver ---- */

// An address (ip + port). Dedup key = (ip, port).
struct CAddress {
    uint32_t ip = 0;
    uint16_t port = 0;
};

// Addrman: a dedup'd table of known addresses.
struct AddrMan {
    std::vector<CAddress> addrs;
    bool AddAddress(const CAddress& a); // dedup; true if newly added
    size_t Size() const { return addrs.size(); }
    const std::vector<CAddress>& All() const { return addrs; }
    void Clear() { addrs.clear(); }
};

// Node registry: connected peers + inventory relay. Mutex-guarded.
struct NodeRegistry {
    std::deque<CNode> nodes; // deque: stable CNode refs across Add
    mutable std::mutex cs;
    void Add(CNode&& n);              // move a peer in
    bool Remove(int sock);            // remove by socket fd
    CNode* FindBySock(int sock);      // peer by socket fd (stable ref)
    size_t Size() const;
    void Clear();                     // close + clear
    void RelayInventory(const CInv&); // send an inv to every peer
};

// Global registry + addrman (for relay + tests).
NodeRegistry& Nodes();
AddrMan& Addresses();

// Threaded driver: StartNode listens + spawns an accept thread (poll-based);
// accepted peers join the registry. StopNode stops + joins + clears.
bool StartNode(uint16_t port);
void StopNode();

/* ---- P2P part 3b: dispatch + outbound connect ---- */

// ProcessMessage: dispatch a received message. version→verack, verack→mark,
// ping→pong, pong→ignore, tx→validate+mempool+relay, block→validate+chain+
// relay. inv/getdata (inventory fetch) land in 3c. Returns false on a bad
// payload; the message is consumed either way.
bool ProcessMessage(CNode& n, const Message& m);

// ConnectNode: dial a peer (outbound), run the version/verack handshake,
// add it to the registry.
bool ConnectNode(const CAddress& a);

// SyncFromPeer: request a peer's headers (getheaders) so the node can catch up
// to its chain. ConnectNode calls it right after the handshake.
bool SyncFromPeer(CNode& n);

// GenerateToAddress: the node mines n coinbase blocks to pk (coinbase-only,
// v1), connects each to the chain, adds to g_blocks + relays. Fills `hashes`
// with the block hashes. False if a block couldn't be solved or connected.
bool GenerateToAddress(uint64_t n, const Uint256& pk, std::vector<Uint256>& hashes);

/* ---- P2P part 3c: inventory (inv/getdata fetch) ---- */

// Inventory list framing: varuint count ‖ CInv[] (each 36 B).
std::vector<uint8_t> inv_list_serialize(const std::vector<CInv>& invs);
bool inv_list_parse(std::vector<CInv>& invs, Reader& r);

#endif // FLOWCOIN_NET_H