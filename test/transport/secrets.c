// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

// Checks that the transport gives nothing of its secrets away by what it
// does with them: that no jump and no address of memory depends on the
// secret of the exchange, on a key that is derived from it or on what a
// packet holds.
//
// The program is run by Valgrind, as mlkem/secrets.c is, which says how
// that works: the secrets are marked as undefined, and Memcheck reports
// where an undefined value decides a jump or serves as an address. The
// program on its own checks nothing.
//
// The exchange itself is ML-KEM, which mlkem/secrets.c runs. Here the
// secret that it gives is marked, and with it everything that follows: the
// first keys, every key after them, the masks of the lengths. Three things
// become public on the way and are marked as defined where they do: the
// session identifier, a packet once it is sealed, and the length that a
// receiver takes from the start of a packet, since it then waits for that
// many bytes. The one jump that depends on a key is that of a packet being
// opened or refused, which is inside ChaCha20-Poly1305 and is run by
// chachapoly/secrets.c; so the receiver here follows the sender by the step
// that opening ends with.
//
// The parts are in transport.c and nowhere else, so this file is
// transport.c with a program after it.
#define transport_initiate transport_secrets_initiate
#define transport_respond transport_secrets_respond
#define transport_complete transport_secrets_complete
#define transport_seal transport_secrets_seal
#define transport_packet_len transport_secrets_packet_len
#define transport_open transport_secrets_open
#define transport_wipe transport_secrets_wipe

#include "net/transport.c"

#include <stdio.h>
#include <valgrind/memcheck.h>

enum : size_t {
    CONTENTS_MAX = 5000,
    NETWORK = 20,
};

static void mark_secret(void *bytes, size_t len)
{
    VALGRIND_MAKE_MEM_UNDEFINED(bytes, len);
}

static void mark_public(void *bytes, size_t len)
{
    VALGRIND_MAKE_MEM_DEFINED(bytes, len);
}

static uint8_t pattern[CONTENTS_MAX];
static uint8_t contents[CONTENTS_MAX];
static uint8_t expected[CONTENTS_MAX + TRANSPORT_OVERHEAD];
static uint8_t packet[CONTENTS_MAX + TRANSPORT_OVERHEAD];

// Whether the keys of a direction are those of another. They are compared
// when all is done, and are public from then on.
static bool keys_are(struct transport_direction *marked, const struct transport_direction *keys)
{
    mark_public(marked, sizeof *marked);
    return memcmp(marked->key, keys->key, sizeof keys->key) == 0 &&
           memcmp(marked->mask, keys->mask, sizeof keys->mask) == 0 &&
           marked->number == keys->number;
}

// Runs the work of the transport with its secrets marked and returns
// whether it gave what it gives without the marks.
static bool run(void)
{
    // Packets that the code for AVX2 takes at once, packets of several
    // batches with and without a rest, and one with no contents.
    static const size_t lengths[] = {0, 1, 40, 448, 449, 1000, 1024, CONTENTS_MAX};
    const uint8_t *seed = pattern;
    const uint8_t *random = pattern + TRANSPORT_SEED_BYTES;
    const uint8_t *network = pattern + TRANSPORT_SEED_BYTES + TRANSPORT_RANDOM_BYTES;
    uint8_t initiation[TRANSPORT_INITIATION_BYTES];
    uint8_t response[TRANSPORT_RESPONSE_BYTES];
    uint8_t dk[MLKEM_DECAPSULATION_KEY_BYTES];
    uint8_t secret[MLKEM_SHARED_SECRET_BYTES];
    struct transport initiator;
    struct transport responder;
    struct transport initiator_marked;
    struct transport responder_marked;
    bool same = true;

    for (size_t i = 0; i < sizeof pattern; i++) {
        pattern[i] = (uint8_t)(167 * i + 13);
    }

    // The exchange without marks, and the secret that it had.
    transport_initiate(&initiator, initiation, seed);
    same &= transport_respond(&responder, response, initiation, random, network, NETWORK);
    transport_complete(&initiator, response, network, NETWORK);
    mlkem_keygen(initiation, dk, seed);
    mlkem_decaps(secret, dk, response);

    // The key derivation, for each of the two ends. Of what it gives, the
    // session identifier is public.
    mark_secret(secret, sizeof secret);
    transport_derive(&initiator_marked, true, secret, network, NETWORK, initiation, response);
    transport_derive(&responder_marked, false, secret, network, NETWORK, initiation, response);
    mark_public(initiator_marked.session, TRANSPORT_SESSION_BYTES);
    mark_public(responder_marked.session, TRANSPORT_SESSION_BYTES);
    same &= memcmp(initiator_marked.session, initiator.session, TRANSPORT_SESSION_BYTES) == 0;
    same &= memcmp(responder_marked.session, responder.session, TRANSPORT_SESSION_BYTES) == 0;
    same &= initiator_marked.state == TRANSPORT_OPEN && responder_marked.state == TRANSPORT_OPEN;

    for (size_t l = 0; l < sizeof lengths / sizeof lengths[0]; l++) {
        const size_t len = lengths[l];
        size_t packet_len;

        // The contents of a packet are as secret as the key.
        memcpy(contents, pattern, len);
        mark_secret(contents, len);
        transport_seal(&initiator, expected, pattern, len);
        transport_seal_work(&initiator_marked.sending, packet, contents, len);
        mark_public(packet, len + TRANSPORT_OVERHEAD);
        same &= memcmp(packet, expected, len + TRANSPORT_OVERHEAD) == 0;

        // The receiver unmasks the length with a secret and then acts on
        // it.
        packet_len = transport_packet_len(&responder_marked, packet);
        mark_public(&packet_len, sizeof packet_len);
        same &= packet_len == len + TRANSPORT_OVERHEAD;

        // And goes on to the next key, as it does when it has opened the
        // packet.
        same &= transport_open(&responder, contents, expected, packet_len);
        responder_marked.receiving.number++;
        transport_succeed(&responder_marked.receiving);
    }

    same &= keys_are(&initiator_marked.sending, &initiator.sending);
    same &= keys_are(&initiator_marked.receiving, &initiator.receiving);
    same &= keys_are(&responder_marked.sending, &responder.sending);
    same &= keys_are(&responder_marked.receiving, &responder.receiving);
    return same;
}

int main(void)
{
    static const struct {
        const char *name;
        unsigned features;
    } levels[] = {
        {"portable", 0},
        {"avx2", CPU_AVX2},
    };
    bool same = true;

    if (!RUNNING_ON_VALGRIND) {
        printf("transport_secrets checks nothing unless Valgrind runs it\n");
        return 1;
    }
    cpu_limit(~0u);
    // Of the processor that Valgrind presents, which need not have all
    // that the real one has.
    const unsigned supported = cpu_features();

    for (size_t l = 0; l < sizeof levels / sizeof levels[0]; l++) {
        if ((levels[l].features & supported) != levels[l].features) {
            printf("skip %s: not supported by this processor\n", levels[l].name);
            continue;
        }
        cpu_limit(levels[l].features);
        const bool level = run();

        printf("%s transport_secrets [%s]\n", level ? "ok  " : "FAIL", levels[l].name);
        same &= level;
    }
    return same ? 0 : 1;
}
