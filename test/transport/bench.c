// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "net/transport.h"
#include "test/bench.h"

#include <stdlib.h>

enum : size_t { LONG_LEN = (size_t)1 << 20 };

static uint8_t seed[TRANSPORT_SEED_BYTES];
static uint8_t random_bytes[TRANSPORT_RANDOM_BYTES];
static const uint8_t network[] = "bench";
static uint8_t initiation[TRANSPORT_INITIATION_BYTES];
static uint8_t response[TRANSPORT_RESPONSE_BYTES];
static uint8_t contents[LONG_LEN];
static uint8_t packet[LONG_LEN + TRANSPORT_OVERHEAD];
static uint8_t opened[LONG_LEN];
static struct transport initiator;
static struct transport responder;
// The initiator as it waits for the response, and the responder as it
// waits for the packet.
static struct transport waiting;
static struct transport receiving;
static size_t len;

static void initiate(void)
{
    transport_initiate(&initiator, initiation, seed);
}

static void respond(void)
{
    if (!transport_respond(&responder, response, initiation, random_bytes, network,
                           sizeof network - 1)) {
        abort();
    }
}

static void complete(void)
{
    initiator = waiting;
    transport_complete(&initiator, response, network, sizeof network - 1);
}

static void seal(void)
{
    transport_seal(&initiator, packet, contents, len);
}

// The same packet every time, to a receiver that is put back to where it
// was before the packet.
static void open(void)
{
    responder = receiving;
    if (transport_packet_len(&responder, packet) != len + TRANSPORT_OVERHEAD ||
        !transport_open(&responder, opened, packet, len + TRANSPORT_OVERHEAD)) {
        abort();
    }
}

void bench_transport(void)
{
    static const struct {
        const char *seal, *open;
        size_t len;
    } sizes[] = {
        {"transport_seal, 64 bytes", "transport_open, 64 bytes", 64},
        {"transport_seal, 256 bytes", "transport_open, 256 bytes", 256},
        {"transport_seal, 1 KiB", "transport_open, 1 KiB", 1024},
        {"transport_seal, 16 KiB", "transport_open, 16 KiB", 16384},
        {"transport_seal, 1 MiB", "transport_open, 1 MiB", LONG_LEN},
    };

    // Memory in use, as in keccak/bench.c.
    for (size_t i = 0; i < LONG_LEN; i++) {
        contents[i] = (uint8_t)(167 * i + 13);
        packet[i] = 1;
        opened[i] = 1;
    }
    for (size_t i = 0; i < sizeof seed; i++) {
        seed[i] = (uint8_t)(167 * i + 13);
    }
    for (size_t i = 0; i < sizeof random_bytes; i++) {
        random_bytes[i] = (uint8_t)(167 * (i + sizeof seed) + 13);
    }

    bench("transport_initiate", initiate, 1, 0);
    waiting = initiator;
    bench("transport_respond", respond, 1, 0);
    bench("transport_complete", complete, 1, 0);
    for (size_t s = 0; s < sizeof sizes / sizeof sizes[0]; s++) {
        len = sizes[s].len;
        receiving = responder;
        receiving.receiving = initiator.sending;
        bench(sizes[s].seal, seal, 1, len);
        // One more packet, which the receiver is set to the start of.
        receiving.receiving = initiator.sending;
        seal();
        bench(sizes[s].open, open, 1, len);
    }
}
