// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// test_net — P2P message layer: header / inv / message framing roundtrips.

#include "net.h"

#include <cstdio>
#include <cstring>
#include <string>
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

    if (failures == 0) std::printf("test_net: ok\n");
    return failures != 0;
}