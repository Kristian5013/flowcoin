// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

// Tests of the parts of transport.c, which nothing outside that file can
// call. What the transport computes shows in its messages and its packets,
// and tests.c compares those with a model. What does not show there is what
// the work leaves on the stack before the stack is cleared, and how much of
// the stack that is: a wipe is worth as much as it reaches of what there is
// to clear.
//
// So this file is transport.c with tests after it. The functions that
// transport.c offers are renamed here, to leave the names to the core that
// the other tests call.
#define transport_initiate transport_parts_initiate
#define transport_respond transport_parts_respond
#define transport_complete transport_parts_complete
#define transport_seal transport_parts_seal
#define transport_packet_len transport_parts_packet_len
#define transport_open transport_parts_open
#define transport_wipe transport_parts_wipe

#include "net/transport.c"

#include "test/check.h"
#include "test/suites.h"

enum : size_t {
    // An output is followed by this many bytes that hold UNWRITTEN before
    // the call.
    GUARD = 16,
};

enum : uint8_t { UNWRITTEN = 0x5c };

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

// A nonce is the number of a packet and then a purpose, the lowest byte
// first in each. No conversation of the tests is long enough to have a
// number of more than one byte.
static void test_nonce(void)
{
    static const uint8_t expected[CHACHAPOLY_NONCE_BYTES] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
    uint8_t nonce[CHACHAPOLY_NONCE_BYTES + GUARD];

    memset(nonce, UNWRITTEN, sizeof nonce);
    transport_nonce(nonce, UINT64_C(0x0807060504030201), UINT32_C(0x0c0b0a09));
    CHECK_BYTES(nonce, expected, sizeof expected);
    CHECK(all_bytes(nonce + CHACHAPOLY_NONCE_BYTES, GUARD, UNWRITTEN));
    // A key has two nonces for a packet, one for each purpose.
    CHECK(TRANSPORT_SEALS != TRANSPORT_SUCCEEDS);
}

#if defined(__OPTIMIZE__)

// What the work leaves on the stack before it is cleared, and how much of
// the stack it uses. An unoptimized build is left out, as cpu.h says.

enum : size_t { WORK_CONTENTS_MAX = 70000 };

static uint8_t work_pattern[WORK_CONTENTS_MAX];
static const uint8_t *const work_seed = work_pattern;
static const uint8_t *const work_random = work_pattern + TRANSPORT_SEED_BYTES;
static uint8_t work_initiation[TRANSPORT_INITIATION_BYTES];
static uint8_t work_response[TRANSPORT_RESPONSE_BYTES];
static uint8_t work_packet[WORK_CONTENTS_MAX + TRANSPORT_OVERHEAD];
static uint8_t work_opened[WORK_CONTENTS_MAX];
static struct transport work_initiator;
static struct transport work_responder;

struct work {
    // The length of the contents of a packet.
    size_t len;
    bool valid;
};

static void work_of_initiate(void *)
{
    transport_initiate_work(&work_initiator, work_initiation, work_seed);
}

static void work_of_respond(void *argument)
{
    struct work *work = argument;

    work->valid = transport_respond_work(&work_responder, work_response, work_initiation,
                                         work_random, nullptr, 0);
}

static void work_of_complete(void *)
{
    transport_complete_work(&work_initiator, work_response, nullptr, 0);
}

static void work_of_seal(void *argument)
{
    const struct work *work = argument;

    transport_seal_work(&work_initiator.sending, work_packet, work_pattern, work->len);
}

static void work_of_open(void *argument)
{
    struct work *work = argument;

    work->valid =
        transport_open_work(&work_responder.receiving, work_opened, work_packet, work->len);
}

#if defined(CPU_X86_64)

// How far below the frame it was called from a call left a byte that is
// not zero.
static size_t depth(struct stack_use use)
{
    size_t zeros = 0;

    while (zeros < use.len && use.bytes[zeros] == 0) {
        zeros++;
    }
    return use.len - zeros;
}

#endif

// The work of a handshake function leaves secrets on the stack, of which
// two are looked for: the same search has to find nothing after the whole
// function (tests.c), and this is what shows that it could. Not under
// AddressSanitizer, which keeps the variables of a function in a place of
// its own.
//
// And what it leaves has to lie within the stack that is cleared after it.
// ML-KEM clears below itself what it worked on, and leaves zeros there,
// so the bytes that are not zero are those of the transport, and they
// reach less than a quarter of the way. A generic build is not measured:
// there a wipe leaves the address it returns to at the bottom of what it
// cleared, as cpu.h says.
static void check_handshake(void (*work)(void *), void *argument,
                            [[maybe_unused]] const uint8_t *one, [[maybe_unused]] size_t one_len,
                            [[maybe_unused]] const uint8_t *other,
                            [[maybe_unused]] size_t other_len)
{
    [[maybe_unused]] const struct stack_use use = check_stack(work, argument);

#if defined(CPU_X86_64)
    CHECK(depth(use) <= CPU_WIPE_STACK / 4);
#endif
#if !defined(__SANITIZE_ADDRESS__)
    CHECK(check_stack_holds(use, one, one_len));
    CHECK(check_stack_holds(use, other, other_len));
#endif
}

// The same for the work on a packet, which leaves the key of the packet
// and the key after it. It has to stay within what cpu_wipe_shallow
// clears, and takes little more than half of that. With AddressSanitizer
// the frames of the cipher are several times as large, and such a build
// is for finding mistakes: it is not measured.
static void check_packet(void (*work)(void *), struct work *argument,
                         const struct transport_direction *direction)
{
    [[maybe_unused]] const struct transport_direction before = *direction;
    [[maybe_unused]] const struct stack_use use = check_stack(work, argument);

#if !defined(__SANITIZE_ADDRESS__)
    CHECK(use.len <= CPU_WIPE_SHALLOW / 4 * 3);
    CHECK(check_stack_holds(use, before.key, sizeof before.key));
    CHECK(check_stack_holds(use, direction->key, sizeof direction->key));
#endif
    CHECK(direction->number == before.number + 1);
}

static void test_workers(void)
{
    // Packets that the code for AVX2 takes at once, and packets of several
    // batches, with and without a rest.
    static const size_t lengths[] = {0, 40, 448, 449, 1000, 1024, 5000, WORK_CONTENTS_MAX};
    enum : size_t { DERIVED = 2 * CHACHAPOLY_KEY_BYTES };
    uint8_t ek[MLKEM_ENCAPSULATION_KEY_BYTES];
    uint8_t dk[MLKEM_DECAPSULATION_KEY_BYTES];
    uint8_t ciphertext[MLKEM_CIPHERTEXT_BYTES];
    uint8_t secret[MLKEM_SHARED_SECRET_BYTES];
    uint8_t derived[TRANSPORT_DERIVED];
    struct keccak sponge;
    struct work work = {.valid = false};

    fill_pattern(work_pattern, sizeof work_pattern);

    // The secrets of the exchange: the decapsulation key, the secret that
    // ML-KEM gives and the first keys that are derived from it.
    mlkem_keygen(ek, dk, work_seed);
    CHECK(mlkem_encaps(ciphertext, secret, ek, work_random));
    kmac256_init(&sponge, secret, sizeof secret, transport_label, sizeof transport_label - 1);
    keccak_absorb(&sponge, ek, sizeof ek);
    keccak_absorb(&sponge, ciphertext, sizeof ciphertext);
    kmac256_finish(&sponge, derived, sizeof derived);

    check_handshake(work_of_initiate, nullptr, dk, 1024, dk + 1024, 512);
    CHECK_BYTES(work_initiation, ek, sizeof ek);
    check_handshake(work_of_respond, &work, secret, sizeof secret, derived, DERIVED);
    CHECK(work.valid);
    CHECK_BYTES(work_response, ciphertext, sizeof ciphertext);
    check_handshake(work_of_complete, nullptr, secret, sizeof secret, derived, DERIVED);
    CHECK_BYTES(work_initiator.session, derived + DERIVED, TRANSPORT_SESSION_BYTES);
    CHECK_BYTES(work_responder.session, derived + DERIVED, TRANSPORT_SESSION_BYTES);

    for (size_t l = 0; l < COUNT(lengths); l++) {
        work.len = lengths[l];
        check_packet(work_of_seal, &work, &work_initiator.sending);
        work.valid = false;
        check_packet(work_of_open, &work, &work_responder.receiving);
        CHECK(work.valid);
        CHECK_BYTES(work_opened, work_pattern, work.len);
    }
}

#endif

void test_transport_parts(void)
{
    test_nonce();
#if defined(__OPTIMIZE__)
    test_workers();
#endif
}
