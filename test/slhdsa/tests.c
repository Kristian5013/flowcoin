// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "crypto/slhdsa.h"

#include "base/cpu.h"
#include "crypto/keccak.h"
#include "test/check.h"
#include "test/slhdsa/vectors.h"
#include "test/suites.h"

#include <string.h>

enum {
    MESSAGE_MAX = 512,
    HASH_LEN = 64,
    // Every output is followed by this many bytes that hold UNWRITTEN
    // before the call. One that no longer does was written by mistake.
    GUARD = 16,
    UNWRITTEN = 0x5c,
    // A signature is 931 values of 32 bytes: the randomizer, 22 FORS
    // values with the 14 nodes of each path, and 8 times the 67 values of
    // a WOTS+ signature with the 8 nodes of a path.
    VALUE_LEN = 32,
    VALUES = SLHDSA_SIGNATURE_BYTES / VALUE_LEN,
};

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

static bool unwritten(const uint8_t *bytes, size_t len)
{
    return all_bytes(bytes, len, UNWRITTEN);
}

// What a signing case signs with, and the signature made of it.
struct signing {
    uint8_t sk[SLHDSA_SECRET_KEY_BYTES];
    uint8_t message[MESSAGE_MAX];
    size_t message_len;
    uint8_t context[SLHDSA_CONTEXT_MAX + 1];
    size_t context_len;
    // The guard bytes after it also serve the lengths that are not that
    // of a signature.
    uint8_t signature[SLHDSA_SIGNATURE_BYTES + GUARD];
};

static struct signing signings[COUNT(slhdsa_sign_vectors)];

// The public key is the second half of the secret key.
static const uint8_t *pk_of(const struct signing *signing)
{
    return signing->sk + SLHDSA_SECRET_KEY_BYTES - SLHDSA_PUBLIC_KEY_BYTES;
}

static bool verifies(const struct signing *signing)
{
    return slhdsa_verify(pk_of(signing), signing->message, signing->message_len, signing->context,
                         signing->context_len, signing->signature, SLHDSA_SIGNATURE_BYTES);
}

static void test_keygen(void)
{
    for (size_t v = 0; v < COUNT(slhdsa_keygen_vectors); v++) {
        uint8_t seed[SLHDSA_SEED_BYTES];
        uint8_t expected[SLHDSA_PUBLIC_KEY_BYTES];
        uint8_t pk[SLHDSA_PUBLIC_KEY_BYTES + GUARD];
        uint8_t sk[SLHDSA_SECRET_KEY_BYTES + GUARD];

        CHECK(unhex(seed, sizeof seed, slhdsa_keygen_vectors[v].seed) == sizeof seed);
        CHECK(unhex(expected, sizeof expected, slhdsa_keygen_vectors[v].pk) == sizeof expected);
        memset(pk, UNWRITTEN, sizeof pk);
        memset(sk, UNWRITTEN, sizeof sk);
        slhdsa_keygen(pk, sk, seed);
        CHECK(unwritten(pk + SLHDSA_PUBLIC_KEY_BYTES, GUARD));
        CHECK(unwritten(sk + SLHDSA_SECRET_KEY_BYTES, GUARD));
        CHECK_BYTES(pk, expected, sizeof expected);
        CHECK_BYTES(sk, seed, sizeof seed);
        CHECK_BYTES(sk + sizeof seed, expected + 32, 32);
    }
}

// The secret key may be computed in the array that holds the seed. The
// seed stays where it is, and what a secret key has more follows it.
static void test_keygen_in_place(void)
{
    uint8_t seed[SLHDSA_SEED_BYTES];
    uint8_t pk[SLHDSA_PUBLIC_KEY_BYTES];
    uint8_t sk[SLHDSA_SECRET_KEY_BYTES];
    uint8_t in_place[SLHDSA_SECRET_KEY_BYTES + GUARD];

    CHECK(unhex(seed, sizeof seed, slhdsa_keygen_vectors[0].seed) == sizeof seed);
    slhdsa_keygen(pk, sk, seed);

    memset(in_place, UNWRITTEN, sizeof in_place);
    memcpy(in_place, seed, sizeof seed);
    memset(pk, UNWRITTEN, sizeof pk);
    slhdsa_keygen(pk, in_place, in_place);
    CHECK(unwritten(in_place + SLHDSA_SECRET_KEY_BYTES, GUARD));
    CHECK_BYTES(in_place, sk, sizeof sk);
    CHECK_BYTES(pk, sk + SLHDSA_SECRET_KEY_BYTES - sizeof pk, sizeof pk);
}

// Signs every case, checks the signature against the known one and that it
// verifies, and keeps it for the tests that follow.
static void test_sign(void)
{
    for (size_t v = 0; v < COUNT(slhdsa_sign_vectors); v++) {
        const struct slhdsa_sign_vector *vector = &slhdsa_sign_vectors[v];
        struct signing *signing = &signings[v];
        uint8_t addrnd[SLHDSA_ADDRND_BYTES];
        uint8_t expected[HASH_LEN];
        uint8_t hash[HASH_LEN];

        CHECK(unhex(signing->sk, sizeof signing->sk, vector->sk) == sizeof signing->sk);
        signing->message_len = unhex(signing->message, sizeof signing->message, vector->message);
        signing->context_len = unhex(signing->context, sizeof signing->context, vector->context);
        const bool hedged = unhex(addrnd, sizeof addrnd, vector->addrnd) == sizeof addrnd;
        CHECK(hedged || vector->addrnd[0] == '\0');
        CHECK(unhex(expected, sizeof expected, vector->signature) == sizeof expected);

        // Where there is no message or no context, there is no pointer to
        // one either.
        memset(signing->signature, UNWRITTEN, sizeof signing->signature);
        slhdsa_sign(signing->signature, signing->sk,
                    signing->message_len != 0 ? signing->message : nullptr, signing->message_len,
                    signing->context_len != 0 ? signing->context : nullptr, signing->context_len,
                    hedged ? addrnd : nullptr);
        CHECK(unwritten(signing->signature + SLHDSA_SIGNATURE_BYTES, GUARD));
        shake256(hash, sizeof hash, signing->signature, SLHDSA_SIGNATURE_BYTES);
        CHECK_BYTES(hash, expected, sizeof expected);

        CHECK(verifies(signing));
        CHECK(slhdsa_verify(pk_of(signing), signing->message_len != 0 ? signing->message : nullptr,
                            signing->message_len,
                            signing->context_len != 0 ? signing->context : nullptr,
                            signing->context_len, signing->signature, SLHDSA_SIGNATURE_BYTES));
    }
}

// A signature with any one of its values changed is not one.
static void test_changed_signature(struct signing *signing)
{
    unsigned long accepted = 0;

    for (size_t value = 0; value < VALUES; value++) {
        // A different bit of each value.
        uint8_t *byte = signing->signature + value * VALUE_LEN + 7 * value % VALUE_LEN;
        const uint8_t bit = (uint8_t)(1 << value % 8);

        *byte ^= bit;
        accepted += verifies(signing);
        *byte ^= bit;
    }
    CHECK(accepted == 0);
    CHECK(verifies(signing));
}

// A signature is one for its message, context and public key only.
static void test_changed_input(struct signing *signing)
{
    uint8_t pk[SLHDSA_PUBLIC_KEY_BYTES];

    // The message and the context are followed by a byte that is not part
    // of them, which the longer lengths below take in.
    CHECK(signing->message_len != 0 && signing->message_len < sizeof signing->message);
    CHECK(signing->context_len != 0 && signing->context_len < SLHDSA_CONTEXT_MAX);

    signing->message[0] ^= 1;
    CHECK(!verifies(signing));
    signing->message[0] ^= 1;
    signing->message[signing->message_len - 1] ^= 0x80;
    CHECK(!verifies(signing));
    signing->message[signing->message_len - 1] ^= 0x80;
    signing->message_len--;
    CHECK(!verifies(signing));
    signing->message_len += 2;
    CHECK(!verifies(signing));
    signing->message_len--;

    signing->context[0] ^= 1;
    CHECK(!verifies(signing));
    signing->context[0] ^= 1;
    signing->context[signing->context_len - 1] ^= 0x80;
    CHECK(!verifies(signing));
    signing->context[signing->context_len - 1] ^= 0x80;
    signing->context_len--;
    CHECK(!verifies(signing));
    signing->context_len += 2;
    CHECK(!verifies(signing));
    signing->context_len--;

    // Each half of the public key, at its first and its last byte.
    for (size_t at = 0; at < 4; at++) {
        memcpy(pk, pk_of(signing), sizeof pk);
        pk[at / 2 * 32 + at % 2 * 31] ^= (uint8_t)(1 << at);
        CHECK(!slhdsa_verify(pk, signing->message, signing->message_len, signing->context,
                             signing->context_len, signing->signature, SLHDSA_SIGNATURE_BYTES));
    }
    CHECK(verifies(signing));
}

// Only a signature of the one length can be one.
static void test_signature_length(const struct signing *signing)
{
    static const size_t lengths[] = {0, 1, SLHDSA_SIGNATURE_BYTES - 32, SLHDSA_SIGNATURE_BYTES - 1,
                                     SLHDSA_SIGNATURE_BYTES + 1};

    for (size_t l = 0; l < COUNT(lengths); l++) {
        CHECK(!slhdsa_verify(pk_of(signing), signing->message, signing->message_len,
                             signing->context, signing->context_len, signing->signature,
                             lengths[l]));
    }
    CHECK(!slhdsa_verify(pk_of(signing), signing->message, signing->message_len, signing->context,
                         signing->context_len, nullptr, 0));
}

// One byte more than a context may have.
enum { TOO_LONG = SLHDSA_CONTEXT_MAX + 1 };

// Signs the message of a case with its first bytes taken off it as a
// context that is too long.
static void sign_long_context(void *argument)
{
    static uint8_t signature[SLHDSA_SIGNATURE_BYTES];
    const struct signing *signing = argument;

    slhdsa_sign(signature, signing->sk, signing->message + TOO_LONG,
                signing->message_len - TOO_LONG, signing->message, TOO_LONG, nullptr);
}

// A context of 256 bytes is too long, whatever the signature. The one
// byte that holds the length of a context would hold zero for it, so the
// hash would take such a context and a message for a message alone that
// begins with the bytes of the context. The signature of that message,
// made without a context, is the signature that must not verify.
static void test_context_length(struct signing *signing)
{
    CHECK(signing->context_len == 0 && signing->message_len > TOO_LONG);
    CHECK(verifies(signing));
    CHECK(!slhdsa_verify(pk_of(signing), signing->message + TOO_LONG,
                         signing->message_len - TOO_LONG, signing->message, TOO_LONG,
                         signing->signature, SLHDSA_SIGNATURE_BYTES));
    // The same split one byte earlier is a context of the longest length
    // and a different hash.
    CHECK(!slhdsa_verify(pk_of(signing), signing->message + SLHDSA_CONTEXT_MAX,
                         signing->message_len - SLHDSA_CONTEXT_MAX, signing->message,
                         SLHDSA_CONTEXT_MAX, signing->signature, SLHDSA_SIGNATURE_BYTES));
    // Nor must it be made. Signing returns nothing to refuse with, and to
    // ask it for this signature is a mistake of the caller, which an
    // assertion stops.
    CHECK(check_aborts(sign_long_context, signing));
}

// What key generation and signing leave behind them. Each is run on a
// stack of its own, which is then searched.

enum : size_t {
    TRACE_MESSAGE_LEN = 64,
    // How far below the frame they are called from the frames of the two
    // functions themselves may reach. What lies there they do not clear.
    TRACE_FRAMES = 512,
};

static uint8_t trace_seed[SLHDSA_SEED_BYTES];
static uint8_t trace_pk[SLHDSA_PUBLIC_KEY_BYTES];
static uint8_t trace_sk[SLHDSA_SECRET_KEY_BYTES];
static uint8_t trace_message[TRACE_MESSAGE_LEN];
static uint8_t trace_signature[SLHDSA_SIGNATURE_BYTES];

struct trace {
    bool sign;
    // Whether the registers were clear when the operation returned.
    bool registers;
};

static void trace_operation(void *argument)
{
    struct trace *trace = argument;

    if (trace->sign) {
        slhdsa_sign(trace_signature, trace_sk, trace_message, TRACE_MESSAGE_LEN, nullptr, 0,
                    nullptr);
    } else {
        slhdsa_keygen(trace_pk, trace_sk, trace_seed);
    }
    trace->registers = check_registers();
}

static void check_trace(bool sign)
{
    struct trace trace = {.sign = sign};
    const struct stack_use use = check_stack(trace_operation, &trace);

    CHECK(trace.registers);
    // No part of SK.seed or SK.prf, which the work of either operation
    // leaves on the stack: parts.c finds them there. An unoptimized build
    // has more on the stack than is cleared, as cpu.h says.
#if defined(__OPTIMIZE__)
    CHECK(!check_stack_holds(use, trace_seed, 2 * 32));
#endif
    // Below the frames of the operation itself every byte is zero, as deep
    // as cpu_wipe() clears.
    CHECK(use.len >= CPU_WIPE_STACK);
    if (use.len >= CPU_WIPE_STACK) {
        CHECK(all_bytes(use.bytes + use.len - CPU_WIPE_STACK, CPU_WIPE_STACK - TRACE_FRAMES, 0));
    }
}

static void test_traces(void)
{
    fill_pattern(trace_seed, sizeof trace_seed);
    fill_pattern(trace_message, sizeof trace_message);
    // Key generation first: it makes the key that signing is given.
    check_trace(false);
    check_trace(true);
    CHECK(slhdsa_verify(trace_pk, trace_message, TRACE_MESSAGE_LEN, nullptr, 0, trace_signature,
                        SLHDSA_SIGNATURE_BYTES));
}

void test_slhdsa(void)
{
    // The second case has a message and a context that is not of the
    // longest length, the fourth a message longer than a context can be
    // and no context.
    enum { BOTH = 1, LONG_MESSAGE = 3 };

    test_keygen();
    test_keygen_in_place();
    test_sign();
    test_changed_signature(&signings[BOTH]);
    test_changed_input(&signings[BOTH]);
    test_signature_length(&signings[BOTH]);
    test_context_length(&signings[LONG_MESSAGE]);
    test_traces();
}
