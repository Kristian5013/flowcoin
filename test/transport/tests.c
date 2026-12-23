// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "net/transport.h"

#include "base/cpu.h"
#include "crypto/keccak.h"
#include "test/check.h"
#include "test/suites.h"
#include "test/transport/vectors.h"

#include <assert.h>
#include <string.h>

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

// What two peers have to agree on, and what a caller supplies, in numbers:
// the header gives most of them by other names.
static_assert(TRANSPORT_INITIATION_BYTES == 1568 && TRANSPORT_RESPONSE_BYTES == 1568);
static_assert(TRANSPORT_SEED_BYTES == 64 && TRANSPORT_RANDOM_BYTES == 32);
static_assert(TRANSPORT_SESSION_BYTES == 32);
static_assert(TRANSPORT_LENGTH_BYTES == 3 && TRANSPORT_OVERHEAD == 19);
static_assert(TRANSPORT_CONTENTS_MAX == 16777215);

enum : size_t {
    // The longest contents in the conversation of the model.
    CONTENTS_MAX = 70000,
    // The test pattern holds all that the peers put in: their random bytes,
    // the name of the network, and what they send each other.
    PATTERN_LEN = TRANSPORT_RESPONDER_AT + COUNT(transport_lengths) + CONTENTS_MAX,
    PACKET_MAX = TRANSPORT_CONTENTS_MAX + TRANSPORT_OVERHEAD,
    // An output is followed by this many bytes that hold UNWRITTEN before a
    // call. One that no longer does was written by mistake.
    GUARD = 64,
    DIGEST_LEN = 64,
};

enum : uint8_t { UNWRITTEN = 0x5c };

static uint8_t pattern[PATTERN_LEN];
static const uint8_t *const seed = pattern;
static const uint8_t *const responder_random = pattern + TRANSPORT_SEED_BYTES;
static const uint8_t *const network = pattern + TRANSPORT_NETWORK_AT;

// The two messages of an exchange.
static uint8_t initiation[TRANSPORT_INITIATION_BYTES + GUARD];
static uint8_t response[TRANSPORT_RESPONSE_BYTES + GUARD];

// A packet and what it opens to, with room for the longest there is, and a
// packet that is sealed and opened in place.
static uint8_t packet[PACKET_MAX + GUARD];
static uint8_t opened[TRANSPORT_CONTENTS_MAX + GUARD];
static uint8_t in_place[CONTENTS_MAX + TRANSPORT_OVERHEAD + GUARD];

static bool unwritten(const uint8_t *bytes, size_t len)
{
    return all_bytes(bytes, len, UNWRITTEN);
}

// Whether a connection is closed and holds nothing: every byte of it is
// zero.
static bool erased(const struct transport *transport)
{
    return transport->state == TRANSPORT_CLOSED &&
           all_bytes((const uint8_t *)transport, sizeof *transport, 0);
}

// Whether two directions are at the same packet with the same key.
static bool same_keys(const struct transport_direction *a, const struct transport_direction *b)
{
    return memcmp(a->key, b->key, sizeof a->key) == 0 &&
           memcmp(a->mask, b->mask, sizeof a->mask) == 0 && a->number == b->number;
}

static bool hashes_to(const uint8_t *bytes, size_t len, const char *hex)
{
    uint8_t expected[DIGEST_LEN];
    uint8_t hash[DIGEST_LEN];

    if (unhex(expected, sizeof expected, hex) != sizeof expected) {
        return false;
    }
    shake256(hash, sizeof hash, bytes, len);
    return memcmp(hash, expected, sizeof hash) == 0;
}

static void check_digest(struct keccak *outputs, const char *expected_hex)
{
    uint8_t expected[DIGEST_LEN];
    uint8_t digest[DIGEST_LEN];

    keccak_squeeze(outputs, digest, sizeof digest);
    CHECK(unhex(expected, sizeof expected, expected_hex) == sizeof expected);
    CHECK_BYTES(digest, expected, sizeof digest);
}

// The exchange of the model between two ends, with the first bytes of the
// name of the network. The ends hold other bytes before it, so what they
// hold afterwards is what the exchange wrote.
static void exchange(struct transport *initiator, struct transport *responder,
                     size_t network_len)
{
    memset(initiator, UNWRITTEN, sizeof *initiator);
    memset(responder, UNWRITTEN, sizeof *responder);
    memset(initiation, UNWRITTEN, sizeof initiation);
    memset(response, UNWRITTEN, sizeof response);

    transport_initiate(initiator, initiation, seed);
    CHECK(initiator->state == TRANSPORT_INITIATED);
    CHECK(unwritten(initiation + TRANSPORT_INITIATION_BYTES, GUARD));
    CHECK(transport_respond(responder, response, initiation, responder_random, network,
                            network_len));
    CHECK(responder->state == TRANSPORT_OPEN);
    CHECK(unwritten(response + TRANSPORT_RESPONSE_BYTES, GUARD));
    transport_complete(initiator, response, network, network_len);
    CHECK(initiator->state == TRANSPORT_OPEN);
}

// The two packet functions, with a check that they wrote what they are to
// write and nothing after it.
static void seal_checked(struct transport *sender, uint8_t *to, const uint8_t *contents,
                         size_t len)
{
    memset(to + len + TRANSPORT_OVERHEAD, UNWRITTEN, GUARD);
    transport_seal(sender, to, contents, len);
    CHECK(unwritten(to + len + TRANSPORT_OVERHEAD, GUARD));
}

static bool open_checked(struct transport *receiver, uint8_t *contents, const uint8_t *from,
                         size_t packet_len)
{
    const size_t len = packet_len - TRANSPORT_OVERHEAD;

    memset(contents + len, UNWRITTEN, GUARD);
    const bool valid = transport_open(receiver, contents, from, packet_len);
    CHECK(unwritten(contents + len, GUARD));
    return valid;
}

// Opens a packet at a copy of the receiver, which is to refuse it: there
// are zeros where the contents would be, and the copy is closed and holds
// no key. The receiver itself stays as it is, since a copy of an end is
// that end.
static void check_refused(const struct transport *receiver, const uint8_t *from,
                          size_t packet_len)
{
    const size_t len = packet_len - TRANSPORT_OVERHEAD;
    struct transport copy = *receiver;

    memset(opened, UNWRITTEN, len);
    CHECK(!open_checked(&copy, opened, from, packet_len));
    CHECK(all_bytes(opened, len, 0));
    CHECK(erased(&copy));
}

// The exchanges of the model: the messages, the session identifier at both
// ends, and what the ends hold when they are open.
static void test_exchanges(void)
{
    uint8_t previous[TRANSPORT_SESSION_BYTES] = {0};

    for (size_t v = 0; v < COUNT(transport_exchanges); v++) {
        const struct transport_exchange *vector = &transport_exchanges[v];
        uint8_t session[TRANSPORT_SESSION_BYTES];
        struct transport initiator;
        struct transport responder;

        exchange(&initiator, &responder, vector->network_len);
        CHECK(hashes_to(initiation, TRANSPORT_INITIATION_BYTES, vector->initiation));
        CHECK(hashes_to(response, TRANSPORT_RESPONSE_BYTES, vector->response));
        CHECK(unhex(session, sizeof session, vector->session) == sizeof session);
        CHECK_BYTES(initiator.session, session, sizeof session);
        CHECK_BYTES(responder.session, session, sizeof session);

        // Another name of the network is another session.
        CHECK(memcmp(session, previous, sizeof session) != 0);
        memcpy(previous, session, sizeof previous);

        // Each end seals with the key that the other opens with, the two
        // directions have keys of their own, and no packet has been sent.
        CHECK(same_keys(&initiator.sending, &responder.receiving));
        CHECK(same_keys(&initiator.receiving, &responder.sending));
        CHECK(memcmp(initiator.sending.key, initiator.receiving.key, CHACHAPOLY_KEY_BYTES) != 0);
        CHECK(initiator.sending.number == 0 && initiator.receiving.number == 0);
        // The seed is gone from the initiator, and the responder never had
        // one.
        CHECK(all_bytes(initiator.seed, sizeof initiator.seed, 0));
        CHECK(all_bytes(responder.seed, sizeof responder.seed, 0));
    }
}

// A network without a name is named by no bytes, wherever they are not.
static void test_no_network(void)
{
    struct transport initiator;
    struct transport responder;
    struct transport nameless;

    exchange(&initiator, &responder, 0);
    transport_initiate(&nameless, initiation, seed);
    transport_complete(&nameless, response, nullptr, 0);
    CHECK_BYTES(nameless.session, initiator.session, TRANSPORT_SESSION_BYTES);
    CHECK(same_keys(&nameless.sending, &initiator.sending));
    CHECK(transport_respond(&nameless, response, initiation, responder_random, nullptr, 0));
    CHECK_BYTES(nameless.session, responder.session, TRANSPORT_SESSION_BYTES);
    CHECK(same_keys(&nameless.sending, &responder.sending));
}

// Sends one packet from an end to the other. It is sealed to another place
// and in place, which give the same packet, and it is opened in both ways.
// The packet is absorbed into `packets`.
static void send(struct transport *sender, struct transport *receiver, const uint8_t *contents,
                 size_t len, struct keccak *packets)
{
    const size_t packet_len = len + TRANSPORT_OVERHEAD;
    uint8_t *const contents_in_place = in_place + TRANSPORT_LENGTH_BYTES;
    // Each end a second time, for the work in place.
    struct transport sender_again = *sender;
    struct transport receiver_again = *receiver;
    const struct transport_direction before = sender->sending;

    assert(len <= CONTENTS_MAX);
    seal_checked(sender, packet, contents, len);
    keccak_absorb(packets, packet, packet_len);
    memcpy(contents_in_place, contents, len);
    seal_checked(&sender_again, in_place, contents_in_place, len);
    CHECK_BYTES(in_place, packet, packet_len);

    // The sender has gone on to the next packet and to another key, the
    // same one both times, and what it receives with is as it was.
    CHECK(sender->sending.number == before.number + 1);
    CHECK(memcmp(sender->sending.key, before.key, sizeof before.key) != 0);
    CHECK(same_keys(&sender->sending, &sender_again.sending));
    CHECK(same_keys(&sender->receiving, &receiver->sending));

    CHECK(same_keys(&receiver->receiving, &before));
    CHECK(transport_packet_len(receiver, packet) == packet_len);
    CHECK(open_checked(receiver, opened, packet, packet_len));
    CHECK_BYTES(opened, contents, len);
    // In place only the contents are written: the length before them and
    // the tag after them stay.
    CHECK(transport_open(&receiver_again, contents_in_place, in_place, packet_len));
    CHECK_BYTES(contents_in_place, contents, len);
    CHECK_BYTES(in_place, packet, TRANSPORT_LENGTH_BYTES);
    CHECK_BYTES(contents_in_place + len, packet + TRANSPORT_LENGTH_BYTES + len,
                CHACHAPOLY_TAG_BYTES);

    // The receiver has gone on with the sender.
    CHECK(same_keys(&receiver->receiving, &sender->sending));
    CHECK(same_keys(&receiver_again.receiving, &sender->sending));
    CHECK(same_keys(&receiver->sending, &sender->receiving));
    CHECK(sender->state == TRANSPORT_OPEN && receiver->state == TRANSPORT_OPEN);
}

// The conversation of the model: the packets of the two sides, turn by
// turn, are byte for byte those that the model seals.
static void test_conversation(void)
{
    struct transport initiator;
    struct transport responder;
    struct keccak from_initiator;
    struct keccak from_responder;

    exchange(&initiator, &responder, 0);
    shake256_init(&from_initiator);
    shake256_init(&from_responder);
    for (size_t i = 0; i < COUNT(transport_lengths); i++) {
        const size_t len = transport_lengths[i];

        send(&initiator, &responder, pattern + i, len, &from_initiator);
        send(&responder, &initiator, pattern + TRANSPORT_RESPONDER_AT + i, len, &from_responder);
    }
    check_digest(&from_initiator, transport_from_initiator);
    check_digest(&from_responder, transport_from_responder);
    CHECK(initiator.sending.number == COUNT(transport_lengths));
    CHECK(responder.sending.number == COUNT(transport_lengths));
}

// A direction far into a connection, where the number of a packet fills
// all the eight bytes that a nonce has for it.
static void test_far(void)
{
    struct transport sender;
    struct transport receiver;
    struct keccak packets;

    exchange(&sender, &receiver, 0);
    memcpy(sender.sending.key, pattern, CHACHAPOLY_KEY_BYTES);
    memcpy(sender.sending.mask, pattern + CHACHAPOLY_KEY_BYTES, TRANSPORT_LENGTH_BYTES);
    sender.sending.number = TRANSPORT_FAR;
    receiver.receiving = sender.sending;

    shake256_init(&packets);
    for (size_t i = 0; i < 2; i++) {
        const uint8_t *contents =
            pattern + CHACHAPOLY_KEY_BYTES + TRANSPORT_LENGTH_BYTES + i * TRANSPORT_FAR_CONTENTS;

        send(&sender, &receiver, contents, TRANSPORT_FAR_CONTENTS, &packets);
        CHECK(sender.sending.number == TRANSPORT_FAR + 1 + i);
    }
    check_digest(&packets, transport_far);
}

// Neither end reads what the other sends: the first packet of each is
// refused by the other.
static void check_estranged(struct transport *initiator, struct transport *responder)
{
    enum : size_t { LEN = 10 };

    CHECK(initiator->state == TRANSPORT_OPEN && responder->state == TRANSPORT_OPEN);
    CHECK(memcmp(initiator->session, responder->session, TRANSPORT_SESSION_BYTES) != 0);
    seal_checked(initiator, packet, pattern, LEN);
    check_refused(responder, packet, LEN + TRANSPORT_OVERHEAD);
    seal_checked(responder, packet, pattern, LEN);
    check_refused(initiator, packet, LEN + TRANSPORT_OVERHEAD);
}

// A response that reaches the initiator changed. The initiator cannot tell
// and opens the connection, with the keys that ML-KEM gives for a
// ciphertext that it rejects, which the model computes as well.
static void test_changed_response(void)
{
    uint8_t session[TRANSPORT_SESSION_BYTES];
    struct transport initiator;
    struct transport responder;

    transport_initiate(&initiator, initiation, seed);
    CHECK(transport_respond(&responder, response, initiation, responder_random, network, 0));
    response[0] ^= 1;
    transport_complete(&initiator, response, network, 0);
    CHECK(unhex(session, sizeof session, transport_session_of_changed) == sizeof session);
    CHECK_BYTES(initiator.session, session, sizeof session);
    check_estranged(&initiator, &responder);
    response[0] ^= 1;

    // Whichever byte it is.
    for (size_t at = 0; at < TRANSPORT_RESPONSE_BYTES; at += 97) {
        CHECK(transport_respond(&responder, response, initiation, responder_random, network, 0));
        transport_initiate(&initiator, initiation, seed);
        response[at] ^= (uint8_t)(1 << at % 8);
        transport_complete(&initiator, response, network, 0);
        check_estranged(&initiator, &responder);
        response[at] ^= (uint8_t)(1 << at % 8);
    }
}

// An initiation that reaches the responder changed, and is an encapsulation
// key still: the last 32 bytes of a key may be any bytes. The response to
// it is none to the key that the initiator made.
static void test_changed_initiation(void)
{
    uint8_t changed[TRANSPORT_INITIATION_BYTES];
    struct transport initiator;
    struct transport responder;

    for (size_t at = TRANSPORT_INITIATION_BYTES - 32; at < TRANSPORT_INITIATION_BYTES; at += 5) {
        transport_initiate(&initiator, initiation, seed);
        memcpy(changed, initiation, sizeof changed);
        changed[at] ^= (uint8_t)(1 << at % 8);
        CHECK(transport_respond(&responder, response, changed, responder_random, network, 0));
        transport_complete(&initiator, response, network, 0);
        check_estranged(&initiator, &responder);
    }
}

// Two peers that do not mean the same network: each has a session of its
// own and refuses what the other sends.
static void test_networks(void)
{
    enum : size_t { NAME = 20 };
    // The lengths of the name that the responder has: with the first, its
    // last byte is another.
    static const size_t lengths[] = {NAME, NAME - 1, NAME + 1, 0};

    for (size_t i = 0; i < COUNT(lengths); i++) {
        uint8_t other[NAME + 1];
        struct transport initiator;
        struct transport responder;

        memcpy(other, network, sizeof other);
        if (i == 0) {
            other[NAME - 1] ^= 1;
        }
        transport_initiate(&initiator, initiation, seed);
        CHECK(transport_respond(&responder, response, initiation, responder_random, other,
                                lengths[i]));
        transport_complete(&initiator, response, network, NAME);
        check_estranged(&initiator, &responder);
    }
}

// An initiation that is no encapsulation key, since one of its numbers is
// not below the modulus (FIPS 203, section 7.2), is turned away: nothing is
// written, and the connection is closed and empty. The tests of ML-KEM have
// every number of a key; here are the first and the last.
static void test_invalid_initiation(void)
{
    uint8_t invalid[TRANSPORT_INITIATION_BYTES];
    struct transport initiator;
    struct transport responder;

    transport_initiate(&initiator, initiation, seed);
    for (size_t which = 0; which < 2; which++) {
        // Twelve bits that are all set.
        memcpy(invalid, initiation, sizeof invalid);
        if (which == 0) {
            invalid[0] = 0xff;
            invalid[1] |= 0x0f;
        } else {
            invalid[TRANSPORT_INITIATION_BYTES - 34] |= 0xf0;
            invalid[TRANSPORT_INITIATION_BYTES - 33] = 0xff;
        }
        memset(&responder, UNWRITTEN, sizeof responder);
        memset(response, UNWRITTEN, sizeof response);
        CHECK(!transport_respond(&responder, response, invalid, responder_random, network, 0));
        CHECK(erased(&responder));
        CHECK(unwritten(response, sizeof response));
    }
    CHECK(transport_respond(&responder, response, initiation, responder_random, network, 0));
    CHECK(responder.state == TRANSPORT_OPEN);
}

// The secret bytes of an exchange may be handed over in the connection
// that they start: the seed of the initiator in the place where the
// connection keeps it, and the random bytes of the responder anywhere in
// its connection. Each is read before the connection is written, and the
// exchange is the one that is made with the bytes elsewhere.
static void test_secrets_in_place(void)
{
    uint8_t message[TRANSPORT_INITIATION_BYTES];
    uint8_t answer[TRANSPORT_RESPONSE_BYTES];
    struct transport initiator;
    struct transport responder;
    struct transport elsewhere;

    memset(&initiator, UNWRITTEN, sizeof initiator);
    memcpy(initiator.seed, seed, TRANSPORT_SEED_BYTES);
    transport_initiate(&initiator, message, initiator.seed);
    CHECK(initiator.state == TRANSPORT_INITIATED);
    CHECK_BYTES(initiator.seed, seed, TRANSPORT_SEED_BYTES);

    transport_initiate(&elsewhere, initiation, seed);
    CHECK_BYTES(message, initiation, sizeof message);
    CHECK(transport_respond(&elsewhere, response, initiation, responder_random, network, 0));

    memset(&responder, UNWRITTEN, sizeof responder);
    memcpy(responder.seed, responder_random, TRANSPORT_RANDOM_BYTES);
    CHECK(transport_respond(&responder, answer, message, responder.seed, network, 0));
    CHECK_BYTES(answer, response, sizeof answer);
    CHECK(responder.state == TRANSPORT_OPEN);
    CHECK_BYTES(responder.session, elsewhere.session, TRANSPORT_SESSION_BYTES);
    CHECK(same_keys(&responder.sending, &elsewhere.sending));
    CHECK(same_keys(&responder.receiving, &elsewhere.receiving));
    // The random bytes are gone from the connection that is open.
    CHECK(all_bytes(responder.seed, TRANSPORT_SEED_BYTES, 0));

    transport_complete(&initiator, answer, network, 0);
    CHECK_BYTES(initiator.session, responder.session, TRANSPORT_SESSION_BYTES);
    CHECK(same_keys(&initiator.sending, &responder.receiving));
    CHECK(same_keys(&initiator.receiving, &responder.sending));
}

// A packet opens only as it was sealed. With any bit of its length or of
// its tag changed, with a byte of its contents changed, or with a byte
// less or more, it is refused, and that ends the connection.
static void test_tampering(void)
{
    static const size_t lengths[] = {0, 1, 63, 64, 449, 1000};
    struct transport initiator;
    struct transport responder;

    exchange(&initiator, &responder, 0);
    // Whatever follows a packet in the buffer.
    fill_pattern(packet, PACKET_MAX);
    for (size_t l = 0; l < COUNT(lengths); l++) {
        const size_t len = lengths[l];
        const size_t packet_len = len + TRANSPORT_OVERHEAD;
        uint8_t *const tag = packet + TRANSPORT_LENGTH_BYTES + len;

        seal_checked(&initiator, packet, pattern + l, len);
        for (size_t bit = 0; bit < 8 * TRANSPORT_LENGTH_BYTES; bit++) {
            packet[bit / 8] ^= (uint8_t)(1 << bit % 8);
            // The receiver takes another length from these bytes. Reading
            // as many bytes as that does not help, nor does reading as
            // many as were sealed. The longest readings are made for the
            // first packet alone, to save the time.
            const size_t taken = transport_packet_len(&responder, packet);

            CHECK(taken != packet_len);
            CHECK(taken == (len ^ ((size_t)1 << bit)) + TRANSPORT_OVERHEAD);
            if (l == 0 || bit < 16) {
                check_refused(&responder, packet, taken);
            }
            check_refused(&responder, packet, packet_len);
            packet[bit / 8] ^= (uint8_t)(1 << bit % 8);
        }
        for (size_t bit = 0; bit < 8 * CHACHAPOLY_TAG_BYTES; bit++) {
            tag[bit / 8] ^= (uint8_t)(1 << bit % 8);
            check_refused(&responder, packet, packet_len);
            tag[bit / 8] ^= (uint8_t)(1 << bit % 8);
        }
        for (size_t at = 0; at < len; at += 7) {
            packet[TRANSPORT_LENGTH_BYTES + at] ^= (uint8_t)(1 << at % 8);
            check_refused(&responder, packet, packet_len);
            packet[TRANSPORT_LENGTH_BYTES + at] ^= (uint8_t)(1 << at % 8);
        }
        if (len != 0) {
            check_refused(&responder, packet, packet_len - 1);
        }
        check_refused(&responder, packet, packet_len + 1);

        // In place the refusal leaves zeros for contents as well.
        struct transport copy = responder;
        uint8_t *const contents_in_place = in_place + TRANSPORT_LENGTH_BYTES;

        memcpy(in_place, packet, packet_len);
        in_place[packet_len - 1] ^= 0x80;
        CHECK(!transport_open(&copy, contents_in_place, in_place, packet_len));
        CHECK(all_bytes(contents_in_place, len, 0));
        CHECK(erased(&copy));

        // And the packet opens, with everything as it was.
        CHECK(open_checked(&responder, opened, packet, packet_len));
        CHECK_BYTES(opened, pattern + l, len);
    }
}

// Packets open in the order they were sealed in and in no other, once
// each, at the other end of their connection.
static void test_order(void)
{
    enum : size_t { LEN = 5, PACKET = LEN + TRANSPORT_OVERHEAD };
    uint8_t packets[3][PACKET + GUARD];
    uint8_t contents[LEN + GUARD];
    struct transport initiator;
    struct transport responder;
    struct transport other_initiator;
    struct transport other_responder;

    exchange(&initiator, &responder, 0);
    for (size_t i = 0; i < 3; i++) {
        seal_checked(&initiator, packets[i], pattern + i, LEN);
    }
    // None but the first comes first.
    check_refused(&responder, packets[1], PACKET);
    check_refused(&responder, packets[2], PACKET);
    CHECK(open_checked(&responder, contents, packets[0], PACKET));
    CHECK_BYTES(contents, pattern, LEN);
    // Then the first is not opened again, and the third is not yet due.
    check_refused(&responder, packets[0], PACKET);
    check_refused(&responder, packets[2], PACKET);
    CHECK(open_checked(&responder, contents, packets[1], PACKET));
    CHECK_BYTES(contents, pattern + 1, LEN);
    check_refused(&responder, packets[0], PACKET);
    check_refused(&responder, packets[1], PACKET);
    CHECK(open_checked(&responder, contents, packets[2], PACKET));
    CHECK_BYTES(contents, pattern + 2, LEN);
    check_refused(&responder, packets[2], PACKET);

    // A packet is not for the end that sealed it, in whichever direction
    // it went.
    check_refused(&initiator, packets[0], PACKET);
    seal_checked(&responder, packets[0], pattern, LEN);
    check_refused(&responder, packets[0], PACKET);
    CHECK(open_checked(&initiator, contents, packets[0], PACKET));

    // Nor for another connection, which is one of other random bytes.
    transport_initiate(&other_initiator, initiation, pattern + TRANSPORT_RANDOM_BYTES);
    CHECK(transport_respond(&other_responder, response, initiation, pattern, network, 0));
    transport_complete(&other_initiator, response, network, 0);
    seal_checked(&initiator, packets[0], pattern, LEN);
    seal_checked(&other_initiator, packets[1], pattern, LEN);
    check_refused(&other_responder, packets[0], PACKET);
    check_refused(&responder, packets[1], PACKET);
    CHECK(open_checked(&other_responder, contents, packets[1], PACKET));
    CHECK(open_checked(&responder, contents, packets[0], PACKET));
}

// A packet with no contents is a packet, and may be given no place for
// contents.
static void test_empty(void)
{
    uint8_t sealed[TRANSPORT_OVERHEAD + GUARD];
    uint8_t again[TRANSPORT_OVERHEAD + GUARD];
    struct transport initiator;
    struct transport responder;
    struct transport copy;

    exchange(&initiator, &responder, 0);
    copy = initiator;
    seal_checked(&initiator, sealed, pattern, 0);
    seal_checked(&copy, again, nullptr, 0);
    CHECK_BYTES(again, sealed, TRANSPORT_OVERHEAD);
    CHECK(transport_packet_len(&responder, sealed) == TRANSPORT_OVERHEAD);
    copy = responder;
    CHECK(transport_open(&copy, nullptr, sealed, TRANSPORT_OVERHEAD));
    sealed[TRANSPORT_OVERHEAD - 1] ^= 1;
    copy = responder;
    CHECK(!transport_open(&copy, nullptr, sealed, TRANSPORT_OVERHEAD));
    CHECK(erased(&copy));
    sealed[TRANSPORT_OVERHEAD - 1] ^= 1;
    CHECK(open_checked(&responder, opened, sealed, TRANSPORT_OVERHEAD));
}

// A call with a connection and a length, made in a process of its own.
struct call {
    struct transport transport;
    size_t len;
    bool valid;
};

static void call_seal(void *argument)
{
    struct call *call = argument;

    transport_seal(&call->transport, packet, packet + TRANSPORT_LENGTH_BYTES, call->len);
}

static void call_open(void *argument)
{
    struct call *call = argument;

    call->valid = transport_open(&call->transport, opened, packet, call->len);
}

static void call_packet_len(void *argument)
{
    struct call *call = argument;

    call->len = transport_packet_len(&call->transport, packet);
}

static void call_complete(void *argument)
{
    struct call *call = argument;

    transport_complete(&call->transport, response, network, 0);
}

// The longest packet there is, and the lengths beyond it, which a call
// does not survive.
static void test_longest(void)
{
    uint8_t *const contents = packet + TRANSPORT_LENGTH_BYTES;
    uint8_t start[TRANSPORT_LENGTH_BYTES];
    struct call call = {};
    struct transport initiator;
    struct transport responder;

    exchange(&initiator, &responder, 0);

    // Whatever a packet starts with, its length is that of a packet: these
    // starts give the least and the most.
    for (size_t i = 0; i < sizeof start; i++) {
        start[i] = responder.receiving.mask[i];
    }
    CHECK(transport_packet_len(&responder, start) == TRANSPORT_OVERHEAD);
    for (size_t i = 0; i < sizeof start; i++) {
        start[i] = (uint8_t)~start[i];
    }
    CHECK(transport_packet_len(&responder, start) == PACKET_MAX);

    call.transport = initiator;
    call.len = TRANSPORT_CONTENTS_MAX;
    CHECK(!check_aborts(call_seal, &call));
    call.len = TRANSPORT_CONTENTS_MAX + 1;
    CHECK(check_aborts(call_seal, &call));

    fill_pattern(contents, TRANSPORT_CONTENTS_MAX);
    seal_checked(&initiator, packet, contents, TRANSPORT_CONTENTS_MAX);
    CHECK(transport_packet_len(&responder, packet) == PACKET_MAX);

    // A packet is no shorter than what surrounds its contents, and no
    // longer than this one.
    call.transport = responder;
    call.len = TRANSPORT_OVERHEAD - 1;
    CHECK(check_aborts(call_open, &call));
    call.len = TRANSPORT_OVERHEAD;
    CHECK(!check_aborts(call_open, &call));
    call.len = PACKET_MAX + 1;
    CHECK(check_aborts(call_open, &call));
    call.len = PACKET_MAX;
    CHECK(!check_aborts(call_open, &call));

    CHECK(open_checked(&responder, opened, packet, PACKET_MAX));
    fill_pattern(contents, TRANSPORT_CONTENTS_MAX);
    CHECK(memcmp(opened, contents, TRANSPORT_CONTENTS_MAX) == 0);
}

// What may be done with a connection depends on its state, and a call out
// of turn ends in a failed assertion.
static void test_states(void)
{
    struct call call = {.len = 1 + TRANSPORT_OVERHEAD};
    struct transport initiator;
    struct transport responder;

    // Closed: nothing but a new exchange.
    CHECK(call.transport.state == TRANSPORT_CLOSED);
    CHECK(check_aborts(call_seal, &call));
    CHECK(check_aborts(call_open, &call));
    CHECK(check_aborts(call_packet_len, &call));
    CHECK(check_aborts(call_complete, &call));

    // Waiting for the response: nothing but that.
    transport_initiate(&initiator, initiation, seed);
    CHECK(transport_respond(&responder, response, initiation, responder_random, network, 0));
    call.transport = initiator;
    CHECK(check_aborts(call_seal, &call));
    CHECK(check_aborts(call_open, &call));
    CHECK(check_aborts(call_packet_len, &call));
    CHECK(!check_aborts(call_complete, &call));

    // Open: packets, and no second response.
    transport_complete(&initiator, response, network, 0);
    call.transport = initiator;
    CHECK(!check_aborts(call_seal, &call));
    CHECK(!check_aborts(call_open, &call));
    CHECK(!check_aborts(call_packet_len, &call));
    CHECK(check_aborts(call_complete, &call));
    call.transport = responder;
    CHECK(check_aborts(call_complete, &call));

    // Closed by a packet that was refused: nothing again.
    seal_checked(&initiator, packet, pattern, 1);
    packet[0] ^= 1;
    CHECK(!transport_open(&responder, opened, packet, 1 + TRANSPORT_OVERHEAD));
    call.transport = responder;
    CHECK(check_aborts(call_seal, &call));
    CHECK(check_aborts(call_open, &call));
    CHECK(check_aborts(call_packet_len, &call));
}

// The packet that a direction is at, put together here from the cipher as
// transport.h describes a packet.
static void seal_by_hand(const struct transport_direction *direction, uint8_t *to,
                         const uint8_t *contents, size_t len)
{
    uint8_t nonce[CHACHAPOLY_NONCE_BYTES] = {0};
    uint8_t *const sealed = to + TRANSPORT_LENGTH_BYTES;

    for (size_t i = 0; i < 8; i++) {
        nonce[i] = (uint8_t)(direction->number >> 8 * i);
    }
    for (size_t i = 0; i < TRANSPORT_LENGTH_BYTES; i++) {
        to[i] = (uint8_t)(len >> 8 * i) ^ direction->mask[i];
    }
    chachapoly_seal(sealed, sealed + len, contents, len, to, TRANSPORT_LENGTH_BYTES, nonce,
                    direction->key);
}

// The numbers of the packets of a direction end where 64 bits do: there is
// no key for a packet after number 2^64 - 1, so the packet of that number
// is neither sealed nor opened.
static void test_last_numbers(void)
{
    enum : size_t { LEN = 1, PACKET = LEN + TRANSPORT_OVERHEAD };
    struct call call = {.len = PACKET};
    struct transport initiator;
    struct transport responder;

    exchange(&initiator, &responder, 0);
    initiator.sending.number = UINT64_MAX - 1;
    responder.receiving.number = UINT64_MAX - 1;

    seal_by_hand(&initiator.sending, in_place, packet + TRANSPORT_LENGTH_BYTES, LEN);
    call.transport = initiator;
    CHECK(!check_aborts(call_seal, &call));
    seal_checked(&initiator, packet, packet + TRANSPORT_LENGTH_BYTES, LEN);
    CHECK_BYTES(packet, in_place, PACKET);
    CHECK(initiator.sending.number == UINT64_MAX);
    call.transport = responder;
    CHECK(!check_aborts(call_open, &call));
    CHECK(open_checked(&responder, opened, packet, PACKET));
    CHECK(responder.receiving.number == UINT64_MAX);

    call.transport = initiator;
    CHECK(check_aborts(call_seal, &call));
    // The receiver stops at a packet that it would have to accept. One
    // that it refuses, it refuses.
    seal_by_hand(&responder.receiving, packet, pattern, LEN);
    call.transport = responder;
    CHECK(check_aborts(call_open, &call));
    packet[PACKET - 1] ^= 1;
    CHECK(!check_aborts(call_open, &call));
    check_refused(&responder, packet, PACKET);
}

static void test_wipe(void)
{
    struct transport initiator;
    struct transport responder;

    exchange(&initiator, &responder, 0);
    CHECK(!erased(&initiator));
    transport_wipe(&initiator);
    CHECK(erased(&initiator));

    // An end that waits for the response holds the seed.
    transport_initiate(&initiator, initiation, seed);
    CHECK(!all_bytes(initiator.seed, sizeof initiator.seed, 0));
    transport_wipe(&initiator);
    CHECK(erased(&initiator));
}

// What the functions leave behind them. Each is run on a stack of its own,
// which is then searched.

enum : size_t {
    // How far below the frame they are called from the frames of the
    // functions themselves may reach. What lies there they do not clear.
    TRACE_FRAMES = 512,
    TRACE_NETWORK = 20,
};

enum trace_operation {
    TRACE_INITIATE,
    TRACE_RESPOND,
    TRACE_COMPLETE,
    TRACE_SEAL,
    TRACE_OPEN,
};

struct trace {
    enum trace_operation operation;
    // The length of the contents of a packet.
    size_t len;
    // Whether the registers were clear when the operation returned.
    bool registers;
    bool valid;
};

static struct transport trace_initiator;
static struct transport trace_responder;

static void trace_run(void *argument)
{
    struct trace *trace = argument;

    switch (trace->operation) {
    case TRACE_INITIATE:
        transport_initiate(&trace_initiator, initiation, seed);
        break;
    case TRACE_RESPOND:
        trace->valid = transport_respond(&trace_responder, response, initiation,
                                         responder_random, network, TRACE_NETWORK);
        break;
    case TRACE_COMPLETE:
        transport_complete(&trace_initiator, response, network, TRACE_NETWORK);
        break;
    case TRACE_SEAL:
        transport_seal(&trace_initiator, packet, pattern, trace->len);
        break;
    case TRACE_OPEN:
        trace->valid = transport_open(&trace_responder, opened, packet,
                                      trace->len + TRANSPORT_OVERHEAD);
        break;
    }
    trace->registers = check_registers();
}

// Runs an operation and checks what every one of them has to leave: clear
// registers, and below the frames of the operation itself zeros, as deep
// as its wipe clears.
static struct stack_use traced(struct trace *trace, size_t wiped)
{
    const struct stack_use use = check_stack(trace_run, trace);

    CHECK(trace->registers);
    CHECK(use.len >= wiped);
    if (use.len >= wiped) {
        CHECK(all_bytes(use.bytes + use.len - wiped, wiped - TRACE_FRAMES, 0));
    }
    return use;
}

// What an exchange computes on the way to its keys, by the parts that it is
// made of.
struct secrets {
    uint8_t dk[MLKEM_DECAPSULATION_KEY_BYTES];
    uint8_t secret[MLKEM_SHARED_SECRET_BYTES];
    // The first key of each direction, and after them the session
    // identifier.
    uint8_t derived[2 * CHACHAPOLY_KEY_BYTES + TRANSPORT_SESSION_BYTES];
};

// A decapsulation key begins with its secret numbers. The encapsulation
// key follows them, then its hash and the second half of the seed.
enum : size_t {
    DK_SECRET_BYTES = MLKEM_DECAPSULATION_KEY_BYTES - MLKEM_ENCAPSULATION_KEY_BYTES - 64,
};

static void secrets_of_exchange(struct secrets *secrets)
{
    static const uint8_t label[] = "FlowCoin transport v1";
    uint8_t ek[MLKEM_ENCAPSULATION_KEY_BYTES];
    uint8_t ciphertext[MLKEM_CIPHERTEXT_BYTES];
    struct keccak sponge;

    mlkem_keygen(ek, secrets->dk, seed);
    CHECK(mlkem_encaps(ciphertext, secrets->secret, ek, responder_random));
    kmac256_init(&sponge, secrets->secret, sizeof secrets->secret, label, sizeof label - 1);
    keccak_absorb(&sponge, network, TRACE_NETWORK);
    keccak_absorb(&sponge, ek, sizeof ek);
    keccak_absorb(&sponge, ciphertext, sizeof ciphertext);
    kmac256_finish(&sponge, secrets->derived, sizeof secrets->derived);
}

// A stack that a handshake function worked on holds none of these, nor the
// keys that an end is left with once it is open. An unoptimized build has
// more on the stack than is cleared, as cpu.h says.
static void check_handshake_trace([[maybe_unused]] struct stack_use use,
                                  [[maybe_unused]] const struct secrets *secrets,
                                  [[maybe_unused]] const struct transport *end)
{
#if defined(__OPTIMIZE__)
    CHECK(!check_stack_holds(use, seed, TRANSPORT_SEED_BYTES));
    CHECK(!check_stack_holds(use, responder_random, TRANSPORT_RANDOM_BYTES));
    CHECK(!check_stack_holds(use, secrets->dk, DK_SECRET_BYTES));
    CHECK(!check_stack_holds(use, secrets->secret, sizeof secrets->secret));
    CHECK(!check_stack_holds(use, secrets->derived, 2 * CHACHAPOLY_KEY_BYTES));
    if (end->state == TRANSPORT_OPEN) {
        CHECK(!check_stack_holds(use, end->sending.key, CHACHAPOLY_KEY_BYTES));
        CHECK(!check_stack_holds(use, end->receiving.key, CHACHAPOLY_KEY_BYTES));
    }
    // And the stack was as deep as transport.h says it has to be.
    CHECK(use.len <= CPU_WIPE_STACK + CPU_WIPE_STACK / 8);
#endif
}

// Nor does a stack that a packet was sealed or opened on hold these: the
// key of the packet and the key after it, the first blocks of the key
// stream, of which the first holds the key of the authenticator, and the
// contents. AddressSanitizer makes the frames of the cipher several times
// as large as they are without it, and what is cleared is not measured for
// that.
static void check_packet_trace([[maybe_unused]] struct stack_use use,
                               [[maybe_unused]] const struct transport_direction *before,
                               [[maybe_unused]] const struct transport_direction *after,
                               [[maybe_unused]] size_t len)
{
#if defined(__OPTIMIZE__) && !defined(__SANITIZE_ADDRESS__)
    uint8_t nonce[CHACHAPOLY_NONCE_BYTES] = {0};
    uint8_t stream[128] = {0};

    for (size_t i = 0; i < 8; i++) {
        nonce[i] = (uint8_t)(before->number >> 8 * i);
    }
    chacha20(stream, stream, sizeof stream, before->key, nonce, 0);
    CHECK(!check_stack_holds(use, before->key, sizeof before->key));
    CHECK(!check_stack_holds(use, after->key, sizeof after->key));
    CHECK(!check_stack_holds(use, stream, sizeof stream));
    CHECK(!check_stack_holds(use, pattern, len));
    // And the stack was as deep as transport.h says it has to be: a wipe
    // that reaches deeper would cost every packet its time.
    CHECK(use.len <= CPU_WIPE_SHALLOW + CPU_WIPE_SHALLOW / 8);
#endif
}

static void test_traces(void)
{
    // A packet that the code for AVX2 takes at once, and longer ones.
    static const size_t lengths[] = {40, 448, 1000, 5000};
    struct trace trace = {.valid = true};
    struct secrets secrets;
    struct stack_use use;

    secrets_of_exchange(&secrets);

    trace.operation = TRACE_INITIATE;
    use = traced(&trace, CPU_WIPE_STACK);
    check_handshake_trace(use, &secrets, &trace_initiator);
    trace.operation = TRACE_RESPOND;
    use = traced(&trace, CPU_WIPE_STACK);
    CHECK(trace.valid);
    check_handshake_trace(use, &secrets, &trace_responder);
    trace.operation = TRACE_COMPLETE;
    use = traced(&trace, CPU_WIPE_STACK);
    check_handshake_trace(use, &secrets, &trace_initiator);
    // The secrets that were looked for are those of this exchange.
    CHECK_BYTES(trace_initiator.session, secrets.derived + 2 * CHACHAPOLY_KEY_BYTES,
                TRANSPORT_SESSION_BYTES);
    CHECK_BYTES(trace_responder.session, trace_initiator.session, TRANSPORT_SESSION_BYTES);

    for (size_t l = 0; l < COUNT(lengths); l++) {
        struct transport_direction before = trace_initiator.sending;

        trace.len = lengths[l];
        trace.operation = TRACE_SEAL;
        use = traced(&trace, CPU_WIPE_SHALLOW);
        check_packet_trace(use, &before, &trace_initiator.sending, trace.len);

        before = trace_responder.receiving;
        trace.operation = TRACE_OPEN;
        use = traced(&trace, CPU_WIPE_SHALLOW);
        CHECK(trace.valid);
        CHECK_BYTES(opened, pattern, trace.len);
        check_packet_trace(use, &before, &trace_responder.receiving, trace.len);
    }

    // A packet that is refused: the key that it was tried with is gone
    // from the connection and from the stack.
    const struct transport_direction before = trace_responder.receiving;

    trace.len = lengths[0];
    trace.operation = TRACE_SEAL;
    traced(&trace, CPU_WIPE_SHALLOW);
    packet[0] ^= 1;
    trace.operation = TRACE_OPEN;
    use = traced(&trace, CPU_WIPE_SHALLOW);
    CHECK(!trace.valid);
    CHECK(erased(&trace_responder));
    check_packet_trace(use, &before, &before, 0);
}

void test_transport(void)
{
    fill_pattern(pattern, sizeof pattern);

    test_exchanges();
    test_no_network();
    test_conversation();
    test_far();
    test_changed_response();
    test_changed_initiation();
    test_networks();
    test_invalid_initiation();
    test_secrets_in_place();
    test_tampering();
    test_order();
    test_empty();
    test_longest();
    test_states();
    test_last_numbers();
    test_wipe();
    test_traces();
}
