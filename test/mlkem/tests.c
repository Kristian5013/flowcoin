// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "crypto/mlkem.h"

#include "base/cpu.h"
#include "crypto/keccak.h"
#include "test/check.h"
#include "test/mlkem/vectors.h"
#include "test/suites.h"

#include <string.h>

enum {
    HASH_LEN = 64,
    // Every output is followed by this many bytes that hold UNWRITTEN
    // before the call. One that no longer does was written by mistake.
    GUARD = 16,
    UNWRITTEN = 0x5c,
    Q = 3329,
};

// How the keys are laid out (FIPS 203, algorithms 13 and 16). An
// encapsulation key is 1024 numbers of 12 bits, which are below q, and the
// seed of the matrix. A decapsulation key is as many numbers of its own,
// the encapsulation key, the SHA3-256 of that, and z.
enum : size_t {
    NUMBERS = 1024,
    NUMBERS_BYTES = NUMBERS * 12 / 8,
    PART_BYTES = 32,
    DK_EK = NUMBERS_BYTES,
    DK_HASH = DK_EK + MLKEM_ENCAPSULATION_KEY_BYTES,
    DK_Z = DK_HASH + PART_BYTES,
};

static_assert(MLKEM_ENCAPSULATION_KEY_BYTES == NUMBERS_BYTES + PART_BYTES);
static_assert(MLKEM_DECAPSULATION_KEY_BYTES == DK_Z + PART_BYTES);

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

static bool unwritten(const uint8_t *bytes, size_t len)
{
    return all_bytes(bytes, len, UNWRITTEN);
}

// Whether the SHAKE256 of the bytes is the one given in hex.
static bool hashes_to(const uint8_t *bytes, size_t len, const char *hex)
{
    uint8_t expected[HASH_LEN];
    uint8_t hash[HASH_LEN];

    if (unhex(expected, sizeof expected, hex) != sizeof expected) {
        return false;
    }
    shake256(hash, sizeof hash, bytes, len);
    return memcmp(hash, expected, sizeof hash) == 0;
}

// A decapsulation key from the two parts that it is given in.
static bool unhex_dk(uint8_t dk[static MLKEM_DECAPSULATION_KEY_BYTES], const char *const parts[2])
{
    const size_t first = unhex(dk, MLKEM_DECAPSULATION_KEY_BYTES, parts[0]);

    return first + unhex(dk + first, MLKEM_DECAPSULATION_KEY_BYTES - first, parts[1]) ==
           MLKEM_DECAPSULATION_KEY_BYTES;
}

// Number i of the numbers of 12 bits that the bytes hold.
static unsigned number_at(const uint8_t *bytes, size_t i)
{
    const uint8_t *three = bytes + 3 * (i / 2);

    return i % 2 == 0 ? (unsigned)(three[0] | (three[1] & 0x0f) << 8)
                      : (unsigned)(three[1] >> 4 | three[2] << 4);
}

static void set_number(uint8_t *bytes, size_t i, unsigned value)
{
    uint8_t *three = bytes + 3 * (i / 2);

    if (i % 2 == 0) {
        three[0] = (uint8_t)value;
        three[1] = (uint8_t)((three[1] & 0xf0) | value >> 8);
    } else {
        three[1] = (uint8_t)((three[1] & 0x0f) | value << 4);
        three[2] = (uint8_t)(value >> 4);
    }
}

struct pair {
    uint8_t ek[MLKEM_ENCAPSULATION_KEY_BYTES + GUARD];
    uint8_t dk[MLKEM_DECAPSULATION_KEY_BYTES + GUARD];
};

// Generates a key pair and checks what holds for every one: nothing is
// written beyond the keys, and the decapsulation key holds the
// encapsulation key, its hash and z.
static void keygen(struct pair *pair, const uint8_t seed[static MLKEM_SEED_BYTES])
{
    uint8_t hash[PART_BYTES];

    memset(pair, UNWRITTEN, sizeof *pair);
    mlkem_keygen(pair->ek, pair->dk, seed);
    CHECK(unwritten(pair->ek + MLKEM_ENCAPSULATION_KEY_BYTES, GUARD));
    CHECK(unwritten(pair->dk + MLKEM_DECAPSULATION_KEY_BYTES, GUARD));
    CHECK_BYTES(pair->dk + DK_EK, pair->ek, MLKEM_ENCAPSULATION_KEY_BYTES);
    sha3_256(hash, pair->ek, MLKEM_ENCAPSULATION_KEY_BYTES);
    CHECK_BYTES(pair->dk + DK_HASH, hash, sizeof hash);
    CHECK_BYTES(pair->dk + DK_Z, seed + MLKEM_SEED_BYTES - PART_BYTES, PART_BYTES);
}

struct sealed {
    uint8_t ciphertext[MLKEM_CIPHERTEXT_BYTES + GUARD];
    uint8_t secret[MLKEM_SHARED_SECRET_BYTES + GUARD];
};

// Encapsulates and checks that nothing is written beyond the outputs, and
// nothing at all for a key that is refused.
static bool encaps(struct sealed *sealed, const uint8_t ek[static MLKEM_ENCAPSULATION_KEY_BYTES],
                   const uint8_t random[static MLKEM_RANDOM_BYTES])
{
    memset(sealed, UNWRITTEN, sizeof *sealed);
    const bool valid = mlkem_encaps(sealed->ciphertext, sealed->secret, ek, random);

    CHECK(unwritten(sealed->ciphertext + MLKEM_CIPHERTEXT_BYTES, GUARD));
    CHECK(unwritten(sealed->secret + MLKEM_SHARED_SECRET_BYTES, GUARD));
    if (!valid) {
        CHECK(unwritten(sealed->ciphertext, MLKEM_CIPHERTEXT_BYTES));
        CHECK(unwritten(sealed->secret, MLKEM_SHARED_SECRET_BYTES));
    }
    return valid;
}

static void decaps(uint8_t secret[static MLKEM_SHARED_SECRET_BYTES],
                   const uint8_t dk[static MLKEM_DECAPSULATION_KEY_BYTES],
                   const uint8_t ciphertext[static MLKEM_CIPHERTEXT_BYTES])
{
    uint8_t out[MLKEM_SHARED_SECRET_BYTES + GUARD];

    memset(out, UNWRITTEN, sizeof out);
    mlkem_decaps(out, dk, ciphertext);
    CHECK(unwritten(out + MLKEM_SHARED_SECRET_BYTES, GUARD));
    memcpy(secret, out, MLKEM_SHARED_SECRET_BYTES);
}

// J(z || c), the secret that algorithm 18 gives for a ciphertext that is
// not what its message encrypts to.
static void rejection(uint8_t secret[static MLKEM_SHARED_SECRET_BYTES],
                      const uint8_t dk[static MLKEM_DECAPSULATION_KEY_BYTES],
                      const uint8_t ciphertext[static MLKEM_CIPHERTEXT_BYTES])
{
    uint8_t input[PART_BYTES + MLKEM_CIPHERTEXT_BYTES];

    memcpy(input, dk + DK_Z, PART_BYTES);
    memcpy(input + PART_BYTES, ciphertext, MLKEM_CIPHERTEXT_BYTES);
    shake256(secret, MLKEM_SHARED_SECRET_BYTES, input, sizeof input);
}

static void test_keygen(void)
{
    for (size_t v = 0; v < COUNT(mlkem_keygen_vectors); v++) {
        const struct mlkem_keygen_vector *vector = &mlkem_keygen_vectors[v];
        uint8_t seed[MLKEM_SEED_BYTES];
        struct pair pair;

        CHECK(unhex(seed, sizeof seed, vector->seed) == sizeof seed);
        keygen(&pair, seed);
        CHECK(hashes_to(pair.ek, MLKEM_ENCAPSULATION_KEY_BYTES, vector->ek));
        CHECK(hashes_to(pair.dk, MLKEM_DECAPSULATION_KEY_BYTES, vector->dk));
    }
}

static void test_encaps(void)
{
    for (size_t v = 0; v < COUNT(mlkem_encaps_vectors); v++) {
        const struct mlkem_encaps_vector *vector = &mlkem_encaps_vectors[v];
        uint8_t dk[MLKEM_DECAPSULATION_KEY_BYTES];
        uint8_t random[MLKEM_RANDOM_BYTES];
        uint8_t expected[MLKEM_SHARED_SECRET_BYTES];
        uint8_t secret[MLKEM_SHARED_SECRET_BYTES];
        struct sealed sealed;

        CHECK(unhex_dk(dk, vector->dk));
        CHECK(unhex(random, sizeof random, vector->random) == sizeof random);
        CHECK(unhex(expected, sizeof expected, vector->secret) == sizeof expected);
        CHECK(encaps(&sealed, dk + DK_EK, random));
        CHECK(hashes_to(sealed.ciphertext, MLKEM_CIPHERTEXT_BYTES, vector->ciphertext));
        CHECK_BYTES(sealed.secret, expected, sizeof expected);
        decaps(secret, dk, sealed.ciphertext);
        CHECK_BYTES(secret, expected, sizeof expected);
    }
}

static void test_decaps(void)
{
    for (size_t v = 0; v < COUNT(mlkem_decaps_vectors); v++) {
        const struct mlkem_decaps_vector *vector = &mlkem_decaps_vectors[v];
        uint8_t dk[MLKEM_DECAPSULATION_KEY_BYTES];
        uint8_t ciphertext[MLKEM_CIPHERTEXT_BYTES];
        uint8_t expected[MLKEM_SHARED_SECRET_BYTES];
        uint8_t secret[MLKEM_SHARED_SECRET_BYTES];

        CHECK(unhex_dk(dk, vector->dk));
        CHECK(unhex(ciphertext, sizeof ciphertext, vector->ciphertext) == sizeof ciphertext);
        CHECK(unhex(expected, sizeof expected, vector->secret) == sizeof expected);
        decaps(secret, dk, ciphertext);
        CHECK_BYTES(secret, expected, sizeof expected);
        // These are ciphertexts that NIST has changed.
        rejection(secret, dk, ciphertext);
        CHECK_BYTES(secret, expected, sizeof expected);
    }
}

// The key pair and the encapsulation of a case that starts from a seed.
static void seed_case(struct pair *pair, struct sealed *sealed, uint8_t random[MLKEM_RANDOM_BYTES],
                      size_t v)
{
    uint8_t seed[MLKEM_SEED_BYTES];

    CHECK(unhex(seed, sizeof seed, mlkem_seed_vectors[v].seed) == sizeof seed);
    CHECK(unhex(random, MLKEM_RANDOM_BYTES, mlkem_seed_vectors[v].random) == MLKEM_RANDOM_BYTES);
    keygen(pair, seed);
    CHECK(encaps(sealed, pair->ek, random));
}

static void test_seeds(void)
{
    for (size_t v = 0; v < COUNT(mlkem_seed_vectors); v++) {
        const struct mlkem_seed_vector *vector = &mlkem_seed_vectors[v];
        uint8_t random[MLKEM_RANDOM_BYTES];
        uint8_t expected[MLKEM_SHARED_SECRET_BYTES];
        uint8_t secret[MLKEM_SHARED_SECRET_BYTES];
        struct pair pair;
        struct sealed sealed;

        seed_case(&pair, &sealed, random, v);
        CHECK(unhex(expected, sizeof expected, vector->secret) == sizeof expected);
        CHECK(hashes_to(pair.ek, MLKEM_ENCAPSULATION_KEY_BYTES, vector->ek));
        CHECK(hashes_to(pair.dk, MLKEM_DECAPSULATION_KEY_BYTES, vector->dk));
        CHECK(hashes_to(sealed.ciphertext, MLKEM_CIPHERTEXT_BYTES, vector->ciphertext));
        CHECK_BYTES(sealed.secret, expected, sizeof expected);
        decaps(secret, pair.dk, sealed.ciphertext);
        CHECK_BYTES(secret, expected, sizeof expected);
    }
}

// The accumulated test of C2SP CCTV, which vectors.py describes: key pairs,
// encapsulations and decapsulations by the thousand, with one hash over all
// that they return.
static void test_accumulated(void)
{
    // All the rounds where a round is quick, and the first hundred of them
    // where it is not.
#if defined(__OPTIMIZE__) && !defined(__SANITIZE_ADDRESS__)
    const size_t answers = COUNT(mlkem_accumulated_vectors);
#else
    const size_t answers = 1;
#endif
    struct keccak inputs;
    struct keccak outputs;
    size_t round = 0;
    size_t agreed = 0;

    shake128_init(&inputs);
    shake128_init(&outputs);
    for (size_t v = 0; v < answers; v++) {
        const struct mlkem_accumulated_vector *vector = &mlkem_accumulated_vectors[v];
        uint8_t expected[32];
        uint8_t answer[32];

        for (; round < vector->rounds; round++) {
            uint8_t seed[MLKEM_SEED_BYTES];
            uint8_t random[MLKEM_RANDOM_BYTES];
            uint8_t random_ciphertext[MLKEM_CIPHERTEXT_BYTES];
            uint8_t ek[MLKEM_ENCAPSULATION_KEY_BYTES];
            uint8_t dk[MLKEM_DECAPSULATION_KEY_BYTES];
            uint8_t ciphertext[MLKEM_CIPHERTEXT_BYTES];
            uint8_t secret[MLKEM_SHARED_SECRET_BYTES];
            uint8_t decapsulated[MLKEM_SHARED_SECRET_BYTES];

            keccak_squeeze(&inputs, seed, sizeof seed);
            keccak_squeeze(&inputs, random, sizeof random);
            keccak_squeeze(&inputs, random_ciphertext, sizeof random_ciphertext);
            mlkem_keygen(ek, dk, seed);
            const bool valid = mlkem_encaps(ciphertext, secret, ek, random);

            mlkem_decaps(decapsulated, dk, ciphertext);
            agreed += valid && memcmp(decapsulated, secret, sizeof secret) == 0;
            mlkem_decaps(decapsulated, dk, random_ciphertext);
            keccak_absorb(&outputs, ek, sizeof ek);
            keccak_absorb(&outputs, dk, sizeof dk);
            keccak_absorb(&outputs, ciphertext, sizeof ciphertext);
            keccak_absorb(&outputs, secret, sizeof secret);
            keccak_absorb(&outputs, decapsulated, sizeof decapsulated);
        }
        // The answer so far, from a copy of the hash, which goes on.
        struct keccak so_far = outputs;

        keccak_squeeze(&so_far, answer, sizeof answer);
        CHECK(unhex(expected, sizeof expected, vector->answer) == sizeof expected);
        CHECK_BYTES(answer, expected, sizeof answer);
        CHECK(agreed == vector->rounds);
    }
}

// A ciphertext that differs from a valid one in a single bit is not what
// its message encrypts to, whichever bit it is, and decapsulation has to
// tell from every byte: the secret is that of a rejection, not the one that
// was encapsulated.
static void test_changed_ciphertext(void)
{
    uint8_t random[MLKEM_RANDOM_BYTES];
    uint8_t expected[MLKEM_SHARED_SECRET_BYTES];
    uint8_t secret[MLKEM_SHARED_SECRET_BYTES];
    struct pair pair;
    struct sealed sealed;
    size_t rejected = 0;

    seed_case(&pair, &sealed, random, 0);
    for (size_t at = 0; at < MLKEM_CIPHERTEXT_BYTES; at++) {
        const uint8_t bit = (uint8_t)(1 << at % 8);

        sealed.ciphertext[at] ^= bit;
        decaps(secret, pair.dk, sealed.ciphertext);
        rejection(expected, pair.dk, sealed.ciphertext);
        rejected += memcmp(secret, expected, sizeof secret) == 0 &&
                    memcmp(secret, sealed.secret, sizeof secret) != 0;
        sealed.ciphertext[at] ^= bit;
    }
    CHECK(rejected == MLKEM_CIPHERTEXT_BYTES);
    decaps(secret, pair.dk, sealed.ciphertext);
    CHECK_BYTES(secret, sealed.secret, sizeof secret);
}

// The first of `count` numbers from number `from` on that is small enough
// for q more to fit into its 12 bits, or `count` if there is none.
static size_t small_number(const uint8_t *bytes, size_t from, size_t count)
{
    for (size_t i = from; i < from + count; i++) {
        if (number_at(bytes, i) + Q < 4096) {
            return i;
        }
    }
    return count;
}

// Decapsulation does not check its key (mlkem.h), so algorithm 18 says
// what a key that was changed leads to.
static void test_changed_key(void)
{
    uint8_t random[MLKEM_RANDOM_BYTES];
    uint8_t expected[MLKEM_SHARED_SECRET_BYTES];
    uint8_t secret[MLKEM_SHARED_SECRET_BYTES];
    struct pair pair;
    struct sealed sealed;

    seed_case(&pair, &sealed, random, 0);

    // The hash of the encapsulation key is taken from the key as it is.
    // With another one the message leads to other randomness and so to
    // another ciphertext: a rejection.
    pair.dk[DK_HASH] ^= 1;
    decaps(secret, pair.dk, sealed.ciphertext);
    rejection(expected, pair.dk, sealed.ciphertext);
    CHECK_BYTES(secret, expected, sizeof secret);
    pair.dk[DK_HASH] ^= 1;

    // So is the encapsulation key, which the message is encrypted with
    // again: another number in it or another seed of the matrix, and the
    // ciphertext is another.
    static const size_t changed[] = {DK_EK, DK_EK + NUMBERS_BYTES - 1, DK_EK + NUMBERS_BYTES,
                                     DK_HASH - 1};
    for (size_t i = 0; i < COUNT(changed); i++) {
        pair.dk[changed[i]] ^= 1;
        decaps(secret, pair.dk, sealed.ciphertext);
        CHECK_BYTES(secret, expected, sizeof secret);
        pair.dk[changed[i]] ^= 1;
    }

    // z is not looked at for a ciphertext that is accepted.
    pair.dk[DK_Z] ^= 1;
    decaps(secret, pair.dk, sealed.ciphertext);
    CHECK_BYTES(secret, sealed.secret, sizeof secret);
    pair.dk[DK_Z] ^= 1;

    // A number of 12 bits stands for its residue modulo q (algorithm 6):
    // with q added to a number of the secret or of the encapsulation key,
    // the key works as before. A quarter of the numbers are small enough.
    for (size_t part = 0; part < 2; part++) {
        uint8_t *numbers = part == 0 ? pair.dk : pair.dk + DK_EK;
        // One of the first polynomial and one of the last, which has the
        // last number.
        const size_t first = small_number(numbers, 0, NUMBERS);
        const size_t last = small_number(numbers, NUMBERS - 256, 256);

        CHECK(first < 256 && last >= NUMBERS - 256 && last < NUMBERS);
        if (first < 256 && last < NUMBERS) {
            set_number(numbers, first, number_at(numbers, first) + Q);
            set_number(numbers, last, number_at(numbers, last) + Q);
            CHECK(number_at(numbers, first) >= Q && number_at(numbers, last) >= Q);
            decaps(secret, pair.dk, sealed.ciphertext);
            CHECK_BYTES(secret, sealed.secret, sizeof secret);
            set_number(numbers, first, number_at(numbers, first) - Q);
            set_number(numbers, last, number_at(numbers, last) - Q);
        }
    }
    CHECK_BYTES(pair.dk + DK_EK, pair.ek, MLKEM_ENCAPSULATION_KEY_BYTES);
}

// An encapsulation key is refused if one of its numbers is not below q
// (FIPS 203, section 7.2), whichever number it is, and it is not refused
// for anything else. The cases that NIST has for this hold q + 1 as the
// first number of a key.
static void test_modulus(void)
{
    static const unsigned refused[] = {Q, Q + 1, 4095};
    uint8_t random[MLKEM_RANDOM_BYTES];
    struct pair pair;
    struct sealed sealed;
    struct sealed again;
    size_t refusals = 0;
    size_t accepted = 0;

    seed_case(&pair, &sealed, random, 0);
    for (size_t i = 0; i < NUMBERS; i++) {
        const unsigned number = number_at(pair.ek, i);

        for (size_t r = 0; r < COUNT(refused); r++) {
            set_number(pair.ek, i, refused[r]);
            refusals += !encaps(&again, pair.ek, random);
        }
        set_number(pair.ek, i, Q - 1);
        accepted += encaps(&again, pair.ek, random);
        set_number(pair.ek, i, number);
    }
    CHECK(refusals == COUNT(refused) * NUMBERS);
    CHECK(accepted == NUMBERS);

    // The seed of the matrix is any 32 bytes.
    memset(pair.ek + NUMBERS_BYTES, 0xff, PART_BYTES);
    CHECK(encaps(&again, pair.ek, random));
    memcpy(pair.ek + NUMBERS_BYTES, pair.dk + DK_EK + NUMBERS_BYTES, PART_BYTES);
    CHECK(encaps(&again, pair.ek, random));
    CHECK_BYTES(again.ciphertext, sealed.ciphertext, MLKEM_CIPHERTEXT_BYTES);
}

// What the three operations leave behind them. Each is run on a stack of
// its own, which is then searched.

enum : size_t {
    // How far below the frame they are called from the frames of the three
    // functions themselves may reach. What lies there they do not clear.
    TRACE_FRAMES = 512,
};

enum trace_operation { TRACE_KEYGEN, TRACE_ENCAPS, TRACE_DECAPS };

static uint8_t trace_seed[MLKEM_SEED_BYTES];
static uint8_t trace_random[MLKEM_RANDOM_BYTES];
static uint8_t trace_ek[MLKEM_ENCAPSULATION_KEY_BYTES];
static uint8_t trace_dk[MLKEM_DECAPSULATION_KEY_BYTES];
static uint8_t trace_ciphertext[MLKEM_CIPHERTEXT_BYTES];
static uint8_t trace_secret[MLKEM_SHARED_SECRET_BYTES];

struct trace {
    enum trace_operation operation;
    // Whether the registers were clear when the operation returned.
    bool registers;
    bool valid;
};

static void trace_run(void *argument)
{
    struct trace *trace = argument;

    switch (trace->operation) {
    case TRACE_KEYGEN:
        mlkem_keygen(trace_ek, trace_dk, trace_seed);
        break;
    case TRACE_ENCAPS:
        trace->valid = mlkem_encaps(trace_ciphertext, trace_secret, trace_ek, trace_random);
        break;
    case TRACE_DECAPS:
        mlkem_decaps(trace_secret, trace_dk, trace_ciphertext);
        break;
    }
    trace->registers = check_registers();
}

static void check_trace(enum trace_operation operation)
{
    struct trace trace = {.operation = operation, .valid = true};
    const struct stack_use use = check_stack(trace_run, &trace);

    CHECK(trace.valid);
    CHECK(trace.registers);
    // No part of what the work of the operation leaves on the stack, where
    // parts.c finds it: for key generation the seed and the seed of the
    // noise that is derived from it (algorithm 13, line 1), for the other
    // two the message, which is the random bytes, and the shared secret. An
    // unoptimized build has more on the stack than is cleared, as cpu.h
    // says.
#if defined(__OPTIMIZE__)
    if (operation == TRACE_KEYGEN) {
        uint8_t input[PART_BYTES + 1];
        uint8_t seeds[2 * PART_BYTES];

        memcpy(input, trace_seed, PART_BYTES);
        input[PART_BYTES] = 4;
        sha3_512(seeds, input, sizeof input);
        CHECK(!check_stack_holds(use, trace_seed, sizeof trace_seed));
        CHECK(!check_stack_holds(use, seeds + PART_BYTES, PART_BYTES));
    } else {
        CHECK(!check_stack_holds(use, trace_random, sizeof trace_random));
        CHECK(!check_stack_holds(use, trace_secret, sizeof trace_secret));
    }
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
    uint8_t pattern[MLKEM_SEED_BYTES + MLKEM_RANDOM_BYTES];
    uint8_t secret[MLKEM_SHARED_SECRET_BYTES];

    fill_pattern(pattern, sizeof pattern);
    memcpy(trace_seed, pattern, sizeof trace_seed);
    memcpy(trace_random, pattern + sizeof trace_seed, sizeof trace_random);
    // In this order: each works with what the one before it made.
    check_trace(TRACE_KEYGEN);
    check_trace(TRACE_ENCAPS);
    memcpy(secret, trace_secret, sizeof secret);
    check_trace(TRACE_DECAPS);
    CHECK_BYTES(trace_secret, secret, sizeof secret);
}

void test_mlkem(void)
{
    test_keygen();
    test_encaps();
    test_decaps();
    test_seeds();
    test_accumulated();
    test_changed_ciphertext();
    test_changed_key();
    test_modulus();
    test_traces();
}
