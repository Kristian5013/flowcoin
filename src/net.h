// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// net.h — ML-KEM-768 (FIPS 203): own implementation on our keccak.
// Role in Bitcoin 0.1.0: net.h/net.cpp (transport). Session transport =
// ML-KEM-768 (ephemeral per session, PFS); the P2P protocol lands on top.
//
// Sizes: pk 1,184 B, sk 2,400 B, ct 1,088 B, ss 32 B.
// sk = indcpa secret (1,152) ‖ pk (1,184) ‖ H(pk) (32) ‖ z (32); z is the
// implicit-rejection seed kept for decapsulation.

#ifndef FLOWCOIN_NET_H
#define FLOWCOIN_NET_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "serialize.h" // Reader
#include "uint256.h"   // Uint256 (CInv hash)

// ML-KEM-768 (k=3): pk 1,184 B, sk 2,400 B, ciphertext 1,088 B.
static constexpr int MLKEM768_PK_SIZE = 1184;
static constexpr int MLKEM768_SK_SIZE = 2400;
static constexpr int MLKEM768_CT_SIZE = 1088;
static constexpr int MLKEM768_SS_SIZE = 32;
// Keygen coins = d ‖ z (64 B; z is stored into sk for implicit rejection).
static constexpr int MLKEM768_COINS_SIZE = 64;

// Keygen: coins (64 B) → pk, sk. Deterministic.
void mlkem_keygen(uint8_t pk[MLKEM768_PK_SIZE], uint8_t sk[MLKEM768_SK_SIZE],
                  const uint8_t coins[MLKEM768_COINS_SIZE]);

// Encaps: coin (32 B randomness) + pk → ct, ss. Deterministic.
void mlkem_encaps(uint8_t ct[MLKEM768_CT_SIZE], uint8_t ss[MLKEM768_SS_SIZE],
                  const uint8_t pk[MLKEM768_PK_SIZE], const uint8_t coin[32]);

// Decaps: sk + ct → ss (the true key, or the implicit-rejection value).
void mlkem_decaps(uint8_t ss[MLKEM768_SS_SIZE],
                  const uint8_t sk[MLKEM768_SK_SIZE],
                  const uint8_t ct[MLKEM768_CT_SIZE]);

/* ---- P2P message layer (Bitcoin 0.1.0 net.h: CMessageHeader / CInv) ---- */

// Message start (magic): 4 bytes, unlikely to occur in normal data. Bitcoin
// uses f9beb4d9; FlowCoin picks its own. TENTATIVE — pin with Kristian.
static constexpr uint8_t MESSAGE_START[4] = {0x46, 0x4c, 0x43, 0x31}; // "FLC1"

// Command strings: ≤ 12 chars, NUL-padded (Bitcoin CMessageHeader::COMMAND_SIZE).
static constexpr int MESSAGE_COMMAND_SIZE = 12;

// Message header (20 B on the wire): magic(4) ‖ command(12, NUL-padded) ‖
// length(u32 LE) = payload byte count.
struct MessageHeader {
    uint8_t magic[4];
    char command[MESSAGE_COMMAND_SIZE];
    uint32_t length;
};

// Inventory (Bitcoin CInv): type + hash.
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

#endif // FLOWCOIN_NET_H