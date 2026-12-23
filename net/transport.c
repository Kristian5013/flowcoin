// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "net/transport.h"

#include "base/bytes.h"
#include "base/cpu.h"
#include "crypto/keccak.h"

#include <assert.h>
#include <string.h>

// The keys of a direction.
//
// The key derivation gives each direction a first key. From there on a key
// has one successor: the first 32 bytes of the block of ChaCha20 that the
// key gives for the nonce of the next packet number, and the three bytes
// after them are the mask of that packet's length. Packet n is sealed with
// the successor of the key that packet n - 1 was sealed with, and packet 0
// with the successor of the first key.
//
// A nonce is the number of a packet in eight bytes and a purpose in four,
// the lowest byte first in each. A key is used with two nonces, one for
// each purpose, and with no other: once to seal its packet and once to
// give its successor. The cipher cannot be run backwards without the key,
// so a key tells nothing of the keys before it.

enum : uint32_t {
    TRANSPORT_SEALS = 0,
    TRANSPORT_SUCCEEDS = 1,
};

static void transport_nonce(uint8_t nonce[static CHACHAPOLY_NONCE_BYTES], uint64_t number,
                            uint32_t purpose)
{
    store64_le(nonce, number);
    store32_le(nonce + 8, purpose);
}

// Replaces the key of a direction with its successor, for the packet that
// the direction numbers.
static void transport_succeed(struct transport_direction *direction)
{
    uint8_t nonce[CHACHAPOLY_NONCE_BYTES];
    uint8_t block[64] = {0};

    transport_nonce(nonce, direction->number, TRANSPORT_SUCCEEDS);
    chacha20(block, block, sizeof block, direction->key, nonce, 0);
    memcpy(direction->key, block, sizeof direction->key);
    memcpy(direction->mask, block + sizeof direction->key, sizeof direction->mask);
}

// The key derivation of SP 800-108, section 4.4: KMAC256 under the secret
// of the exchange. Its label names this protocol and its version. Its
// context is the name of the network and the two messages of the exchange,
// so the keys are those of this exchange in every byte that was sent: two
// peers who do not hold the same messages, or do not mean the same network,
// derive different keys and different session identifiers.
//
// The output is the first key of the direction from the initiator, the
// first key of the direction to it, and the session identifier.
static const uint8_t transport_label[] = "FlowCoin transport v1";

enum : size_t {
    TRANSPORT_DERIVED = 2 * CHACHAPOLY_KEY_BYTES + TRANSPORT_SESSION_BYTES,
};

static void transport_derive(struct transport *transport, bool initiator,
                             const uint8_t secret[static MLKEM_SHARED_SECRET_BYTES],
                             const uint8_t *network, size_t network_len,
                             const uint8_t initiation[static TRANSPORT_INITIATION_BYTES],
                             const uint8_t response[static TRANSPORT_RESPONSE_BYTES])
{
    struct keccak sponge;
    uint8_t derived[TRANSPORT_DERIVED];
    const uint8_t *from_initiator = derived;
    const uint8_t *to_initiator = derived + CHACHAPOLY_KEY_BYTES;

    // The string without the zero that ends it.
    kmac256_init(&sponge, secret, MLKEM_SHARED_SECRET_BYTES, transport_label,
                 sizeof transport_label - 1);
    keccak_absorb(&sponge, network, network_len);
    keccak_absorb(&sponge, initiation, TRANSPORT_INITIATION_BYTES);
    keccak_absorb(&sponge, response, TRANSPORT_RESPONSE_BYTES);
    kmac256_finish(&sponge, derived, sizeof derived);

    // The seed of the initiator ends here.
    *transport = (struct transport){.state = TRANSPORT_OPEN};
    memcpy(transport->sending.key, initiator ? from_initiator : to_initiator,
           CHACHAPOLY_KEY_BYTES);
    memcpy(transport->receiving.key, initiator ? to_initiator : from_initiator,
           CHACHAPOLY_KEY_BYTES);
    memcpy(transport->session, derived + 2 * CHACHAPOLY_KEY_BYTES, TRANSPORT_SESSION_BYTES);
    transport_succeed(&transport->sending);
    transport_succeed(&transport->receiving);
}

// Every function that works with a key is one call followed by a wipe of
// the stack below it and of the registers, as in mlkem.c: so the call is
// never inlined, and what it reaches of the stack is less than the wipe
// clears. The handshake has the keys of ML-KEM among its variables and
// under it the functions of ML-KEM, which wipe what they used themselves.
static_assert(MLKEM_ENCAPSULATION_KEY_BYTES + MLKEM_DECAPSULATION_KEY_BYTES + 1024 <=
              CPU_WIPE_STACK / 8);

[[gnu::noinline]] static void
transport_initiate_work(struct transport *transport,
                        uint8_t initiation[static TRANSPORT_INITIATION_BYTES],
                        const uint8_t seed[static TRANSPORT_SEED_BYTES])
{
    struct transport initiated = {.state = TRANSPORT_INITIATED};
    uint8_t dk[MLKEM_DECAPSULATION_KEY_BYTES];

    // The decapsulation key is computed again from the seed when the
    // response is there, which is the one time it is needed.
    mlkem_keygen(initiation, dk, seed);
    // By way of a copy: a caller may have drawn the seed in the very place
    // it is kept in.
    memcpy(initiated.seed, seed, TRANSPORT_SEED_BYTES);
    *transport = initiated;
}

void transport_initiate(struct transport *transport,
                        uint8_t initiation[static TRANSPORT_INITIATION_BYTES],
                        const uint8_t seed[static TRANSPORT_SEED_BYTES])
{
    transport_initiate_work(transport, initiation, seed);
    cpu_wipe();
}

[[gnu::noinline]] static bool
transport_respond_work(struct transport *transport,
                       uint8_t response[static TRANSPORT_RESPONSE_BYTES],
                       const uint8_t initiation[static TRANSPORT_INITIATION_BYTES],
                       const uint8_t random[static TRANSPORT_RANDOM_BYTES],
                       const uint8_t *network, size_t network_len)
{
    uint8_t secret[MLKEM_SHARED_SECRET_BYTES];

    // The connection is written when the random bytes have been used: a
    // caller may have drawn them in it.
    if (!mlkem_encaps(response, secret, initiation, random)) {
        *transport = (struct transport){.state = TRANSPORT_CLOSED};
        return false;
    }
    transport_derive(transport, false, secret, network, network_len, initiation, response);
    return true;
}

bool transport_respond(struct transport *transport,
                       uint8_t response[static TRANSPORT_RESPONSE_BYTES],
                       const uint8_t initiation[static TRANSPORT_INITIATION_BYTES],
                       const uint8_t random[static TRANSPORT_RANDOM_BYTES],
                       const uint8_t *network, size_t network_len)
{
    const bool valid =
        transport_respond_work(transport, response, initiation, random, network, network_len);

    cpu_wipe();
    return valid;
}

[[gnu::noinline]] static void
transport_complete_work(struct transport *transport,
                        const uint8_t response[static TRANSPORT_RESPONSE_BYTES],
                        const uint8_t *network, size_t network_len)
{
    uint8_t initiation[TRANSPORT_INITIATION_BYTES];
    uint8_t dk[MLKEM_DECAPSULATION_KEY_BYTES];
    uint8_t secret[MLKEM_SHARED_SECRET_BYTES];

    mlkem_keygen(initiation, dk, transport->seed);
    mlkem_decaps(secret, dk, response);
    transport_derive(transport, true, secret, network, network_len, initiation, response);
}

void transport_complete(struct transport *transport,
                        const uint8_t response[static TRANSPORT_RESPONSE_BYTES],
                        const uint8_t *network, size_t network_len)
{
    assert(transport->state == TRANSPORT_INITIATED);

    transport_complete_work(transport, response, network, network_len);
    cpu_wipe();
}

[[gnu::noinline]] static void transport_seal_work(struct transport_direction *sending,
                                                  uint8_t *packet, const uint8_t *contents,
                                                  size_t len)
{
    uint8_t nonce[CHACHAPOLY_NONCE_BYTES];
    uint8_t *sealed = packet + TRANSPORT_LENGTH_BYTES;

    for (size_t i = 0; i < TRANSPORT_LENGTH_BYTES; i++) {
        packet[i] = (uint8_t)(len >> (8 * i)) ^ sending->mask[i];
    }
    // The tag covers the length as it is sent.
    transport_nonce(nonce, sending->number, TRANSPORT_SEALS);
    chachapoly_seal(sealed, sealed + len, contents, len, packet, TRANSPORT_LENGTH_BYTES, nonce,
                    sending->key);

    assert(sending->number != UINT64_MAX);
    sending->number++;
    transport_succeed(sending);
}

void transport_seal(struct transport *transport, uint8_t *packet, const uint8_t *contents,
                    size_t len)
{
    assert(transport->state == TRANSPORT_OPEN);
    assert(len <= TRANSPORT_CONTENTS_MAX);

    transport_seal_work(&transport->sending, packet, contents, len);
    cpu_wipe_shallow();
}

size_t transport_packet_len(const struct transport *transport,
                            const uint8_t start[static TRANSPORT_LENGTH_BYTES])
{
    size_t len = 0;

    assert(transport->state == TRANSPORT_OPEN);

    for (size_t i = 0; i < TRANSPORT_LENGTH_BYTES; i++) {
        len |= (size_t)(start[i] ^ transport->receiving.mask[i]) << (8 * i);
    }
    return len + TRANSPORT_OVERHEAD;
}

[[gnu::noinline]] static bool transport_open_work(struct transport_direction *receiving,
                                                  uint8_t *contents, const uint8_t *packet,
                                                  size_t len)
{
    uint8_t nonce[CHACHAPOLY_NONCE_BYTES];
    const uint8_t *sealed = packet + TRANSPORT_LENGTH_BYTES;

    // A length that is not the one that was sealed fails here, with the
    // tag: the receiver took len from the start of the packet, so those
    // bytes were changed, or the packet is no packet of the peer.
    transport_nonce(nonce, receiving->number, TRANSPORT_SEALS);
    if (!chachapoly_open(contents, sealed, len, sealed + len, packet, TRANSPORT_LENGTH_BYTES,
                         nonce, receiving->key)) {
        return false;
    }

    assert(receiving->number != UINT64_MAX);
    receiving->number++;
    transport_succeed(receiving);
    return true;
}

bool transport_open(struct transport *transport, uint8_t *contents, const uint8_t *packet,
                    size_t packet_len)
{
    assert(transport->state == TRANSPORT_OPEN);
    assert(packet_len >= TRANSPORT_OVERHEAD &&
           packet_len - TRANSPORT_OVERHEAD <= TRANSPORT_CONTENTS_MAX);

    const bool opened = transport_open_work(&transport->receiving, contents, packet,
                                            packet_len - TRANSPORT_OVERHEAD);

    if (!opened) {
        transport_wipe(transport);
    }
    cpu_wipe_shallow();
    return opened;
}

// A connection of zeros is a closed one.
static_assert(TRANSPORT_CLOSED == 0);

void transport_wipe(struct transport *transport)
{
    memset_explicit(transport, 0, sizeof *transport);
}
