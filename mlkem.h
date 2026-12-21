// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#ifndef MLKEM_H
#define MLKEM_H

#include <stddef.h>
#include <stdint.h>

// ML-KEM-1024: the module-lattice-based key-encapsulation mechanism of
// FIPS 203, in security category 5. Two parties use it to agree on a secret
// over a channel that anyone may read: one generates a key pair and sends
// the encapsulation key, the other encapsulates to that key and sends the
// ciphertext back, and both then hold the same 32 bytes.
//
// The functions are key generation, encapsulation and decapsulation as the
// standard defines them once the randomness is drawn (algorithms 16, 17 and
// 18), and keys and ciphertexts are the byte strings of the standard.
// Randomness is an argument: nothing here generates any.
//
// None of the three branches on or indexes by a secret value. The time they
// take depends on the 32 bytes of an encapsulation key that its matrix is
// expanded from, which are public, and on nothing else. Before returning
// they clear the stack they worked on and the registers (cpu_wipe in
// cpu.h), so that no copy of a secret value outlives the call. The stack
// has to have the room that this takes, CPU_WIPE_STACK bytes.
//
// No output of a function overlaps one of its inputs.

enum : size_t {
    MLKEM_SEED_BYTES = 64,
    MLKEM_ENCAPSULATION_KEY_BYTES = 1568,
    MLKEM_DECAPSULATION_KEY_BYTES = 3168,
    MLKEM_CIPHERTEXT_BYTES = 1568,
    MLKEM_RANDOM_BYTES = 32,
    MLKEM_SHARED_SECRET_BYTES = 32,
};

// Computes the key pair of a seed. The seed is d followed by z of the
// standard, 32 bytes each: 64 bytes from a random generator of full
// strength, used for one key pair and kept as secret as the decapsulation
// key. The same seed gives the same key pair again, so a key that is kept
// is best kept as its seed.
void mlkem_keygen(uint8_t ek[static MLKEM_ENCAPSULATION_KEY_BYTES],
                  uint8_t dk[static MLKEM_DECAPSULATION_KEY_BYTES],
                  const uint8_t seed[static MLKEM_SEED_BYTES]);

// Encapsulates to an encapsulation key: computes a shared secret and the
// ciphertext that carries it to the holder of the decapsulation key.
// `random` is m of the standard: 32 fresh bytes from a random generator of
// full strength, used once and kept secret.
//
// Returns false, and writes nothing, if ek is not an encapsulation key:
// one of its numbers is not below the modulus (FIPS 203, section 7.2). A
// key received from another party has to pass this, and no other check is
// needed.
[[nodiscard]] bool mlkem_encaps(uint8_t ciphertext[static MLKEM_CIPHERTEXT_BYTES],
                                uint8_t secret[static MLKEM_SHARED_SECRET_BYTES],
                                const uint8_t ek[static MLKEM_ENCAPSULATION_KEY_BYTES],
                                const uint8_t random[static MLKEM_RANDOM_BYTES]);

// Computes the shared secret of a ciphertext. For a ciphertext that was
// not made by encapsulating to the key of dk, the result is a value that
// nobody else can predict and that tells nothing apart from a shared
// secret: decapsulation never reports that a ciphertext was wrong, and the
// two parties find out by the secrets not matching.
//
// dk has to be a decapsulation key as mlkem_keygen made it. The standard
// has a check for keys that were stored (section 7.3), which compares a
// hash inside the key; it is not offered, because nothing here stores a
// decapsulation key: the seed is what gets stored.
void mlkem_decaps(uint8_t secret[static MLKEM_SHARED_SECRET_BYTES],
                  const uint8_t dk[static MLKEM_DECAPSULATION_KEY_BYTES],
                  const uint8_t ciphertext[static MLKEM_CIPHERTEXT_BYTES]);

#endif
