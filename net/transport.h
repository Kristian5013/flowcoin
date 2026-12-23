// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#ifndef TRANSPORT_H
#define TRANSPORT_H

#include "crypto/chachapoly.h"
#include "crypto/mlkem.h"

#include <stddef.h>
#include <stdint.h>

// The encryption of a connection between two peers.
//
// The peer that opens the connection, the initiator, generates an
// ML-KEM-1024 key pair for it and sends the encapsulation key. The other,
// the responder, encapsulates to that key and sends the ciphertext back.
// Both then hold a secret that nobody who read the two messages can
// compute. From it, from the two messages and from the name of the network
// they derive, with KMAC256, a key for each direction and an identifier of
// the session. Everything after that goes in packets that are sealed with
// ChaCha20-Poly1305, and the length of a packet is sent under a mask.
//
// Every packet is sealed under a key of its own, which is computed from
// the key of the packet before it and replaces it, so a peer whose memory
// is read holds nothing that opens what was sent earlier. The key pair is
// used for one connection and is gone once the keys are derived.
//
// The exchange proves to neither peer who the other is: someone in the
// path can make an exchange with each of them and read everything. The two
// then hold different session identifiers, so a peer that has a signature
// key proves itself by signing its identifier, in a message of the
// protocol that runs on top. Nor is it hidden how much is sent and when,
// or that a connection starts with an encapsulation key of ML-KEM; all
// that follows the exchange looks like random bytes.
//
// Nothing here reads or writes a connection or draws random bytes: the
// caller moves the bytes, and supplies the random ones. The handshake
// functions clear the stack they worked on and the registers before they
// return (cpu_wipe in cpu.h), and the stack has to have the room for it:
// CPU_WIPE_STACK bytes and an eighth more. The packet functions clear with
// cpu_wipe_shallow, and take CPU_WIPE_SHALLOW bytes and an eighth more.

enum : size_t {
    // The two messages of the exchange: an encapsulation key, and the
    // ciphertext that answers it.
    TRANSPORT_INITIATION_BYTES = MLKEM_ENCAPSULATION_KEY_BYTES,
    TRANSPORT_RESPONSE_BYTES = MLKEM_CIPHERTEXT_BYTES,
    TRANSPORT_SEED_BYTES = MLKEM_SEED_BYTES,
    TRANSPORT_RANDOM_BYTES = MLKEM_RANDOM_BYTES,
    TRANSPORT_SESSION_BYTES = 32,
    // A packet is the length of its contents in three bytes, the lowest
    // first, under a mask; the contents, encrypted; and the tag of both.
    TRANSPORT_LENGTH_BYTES = 3,
    TRANSPORT_OVERHEAD = TRANSPORT_LENGTH_BYTES + CHACHAPOLY_TAG_BYTES,
    TRANSPORT_CONTENTS_MAX = ((size_t)1 << 8 * TRANSPORT_LENGTH_BYTES) - 1,
};

// What a peer may do with a connection.
enum transport_state : uint8_t {
    // Nothing: no exchange was made, or one failed, or a packet was
    // refused.
    TRANSPORT_CLOSED,
    // The initiator has sent its key and waits for the response.
    TRANSPORT_INITIATED,
    // Packets are sealed and opened.
    TRANSPORT_OPEN,
};

// One direction of a connection.
struct transport_direction {
    // The key of the next packet and the mask of its length.
    uint8_t key[CHACHAPOLY_KEY_BYTES];
    uint8_t mask[TRANSPORT_LENGTH_BYTES];
    // How many packets came before it.
    uint64_t number;
};

// One end of a connection. A function below starts it; only `state` and
// `session` are for the caller to read.
struct transport {
    enum transport_state state;
    struct transport_direction sending;
    struct transport_direction receiving;
    // The identifier of the session, once the connection is open: the same
    // 32 bytes at both ends of one exchange, and others for any other
    // exchange. It is no secret.
    uint8_t session[TRANSPORT_SESSION_BYTES];
    // What the key pair of the initiator is computed from, while it waits.
    uint8_t seed[TRANSPORT_SEED_BYTES];
};

// The first step of the initiator: writes the message that opens the
// exchange. `seed` is 64 fresh bytes from a random generator of full
// strength, used for this connection alone and kept secret. It may be
// transport->seed, drawn in the place where the connection keeps it.
void transport_initiate(struct transport *transport,
                        uint8_t initiation[static TRANSPORT_INITIATION_BYTES],
                        const uint8_t seed[static TRANSPORT_SEED_BYTES]);

// The step of the responder: takes the message of the initiator, writes
// the message that answers it, and opens the connection. `random` is 32
// fresh bytes from a random generator of full strength, used once and kept
// secret. They may lie in the connection, which is written when they have
// been used. `network` is a byte string that names the network the peers
// belong to; two peers that mean different networks derive different keys.
//
// Returns false, and leaves the connection closed, if `initiation` is not
// an encapsulation key. The connection is then to be dropped.
[[nodiscard]] bool transport_respond(struct transport *transport,
                                     uint8_t response[static TRANSPORT_RESPONSE_BYTES],
                                     const uint8_t initiation[static TRANSPORT_INITIATION_BYTES],
                                     const uint8_t random[static TRANSPORT_RANDOM_BYTES],
                                     const uint8_t *network, size_t network_len);

// The second step of the initiator: takes the response and opens the
// connection. A response that was not made for the initiation opens it as
// well, with keys that nobody else holds: the first packet received is
// then refused.
void transport_complete(struct transport *transport,
                        const uint8_t response[static TRANSPORT_RESPONSE_BYTES],
                        const uint8_t *network, size_t network_len);

// Seals len bytes, at most TRANSPORT_CONTENTS_MAX, into the next packet to
// send, which is len + TRANSPORT_OVERHEAD bytes. Packets are opened in the
// order they were sealed in, so they have to be sent in that order.
//
// `contents` may be the place that the contents have in the packet,
// packet + TRANSPORT_LENGTH_BYTES, and overlaps the packet in no other
// way. It may be null if len is zero.
void transport_seal(struct transport *transport, uint8_t *packet, const uint8_t *contents,
                    size_t len);

// The length of the packet that starts with these bytes, which are the
// first of the next packet to open: so a receiver learns how much more to
// read. It is at least TRANSPORT_OVERHEAD and at most that and
// TRANSPORT_CONTENTS_MAX, whatever was received.
size_t transport_packet_len(const struct transport *transport,
                            const uint8_t start[static TRANSPORT_LENGTH_BYTES]);

// Opens the next packet received and writes its contents, which are
// packet_len - TRANSPORT_OVERHEAD bytes. packet_len is what
// transport_packet_len gave for the start of the packet.
//
// Returns false if the packet is not the one that the peer sealed next:
// it was changed on the way, or made by someone else, or is not in its
// place. The contents are then zeros, the connection is closed and its
// keys are erased: nothing more is sent or received on it.
//
// `contents` may be packet + TRANSPORT_LENGTH_BYTES, and overlaps the
// packet in no other way.
[[nodiscard]] bool transport_open(struct transport *transport, uint8_t *contents,
                                  const uint8_t *packet, size_t packet_len);

// Erases the keys and closes the connection. Every connection ends here.
void transport_wipe(struct transport *transport);

#endif
