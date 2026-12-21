// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#ifndef SLHDSA_H
#define SLHDSA_H

#include <stddef.h>
#include <stdint.h>

// SLH-DSA-SHAKE-256s: the stateless hash-based signature scheme of FIPS 205
// over SHAKE256, in security category 5, with the smaller of the two
// signature sizes of that category. It is the signature of FlowCoin.
//
// The functions are key generation, pure signing and pure verification as
// the standard defines them (algorithms 18, 22 and 24), and keys and
// signatures are the byte strings of the standard. Randomness is an
// argument: nothing here generates any.
//
// Key generation and signing do not branch on or index by secret values;
// what they do depends on the secret key only through the bytes they hash.
// Before returning they clear the stack they worked on and the registers
// (cpu_wipe in cpu.h), so that no copy of a secret value outlives the call.
// The stack has to have the room that this takes, CPU_WIPE_STACK bytes.
// Verification handles public values only and clears nothing.

enum : size_t {
    SLHDSA_SEED_BYTES = 96,
    SLHDSA_PUBLIC_KEY_BYTES = 64,
    SLHDSA_SECRET_KEY_BYTES = 128,
    SLHDSA_SIGNATURE_BYTES = 29792,
    SLHDSA_ADDRND_BYTES = 32,
    SLHDSA_CONTEXT_MAX = 255,
};

// Computes the key pair of a seed. The seed is SK.seed, SK.prf and PK.seed
// of the standard, 32 bytes each: 96 bytes from a random generator of full
// strength, to be kept as secret as the key. The secret key is the seed
// followed by the second half of the public key, so the seed is all that
// has to be stored, and sk may be the array that holds it.
void slhdsa_keygen(uint8_t pk[static SLHDSA_PUBLIC_KEY_BYTES],
                   uint8_t sk[static SLHDSA_SECRET_KEY_BYTES],
                   const uint8_t seed[static SLHDSA_SEED_BYTES]);

// Signs a message. The context is a string of at most SLHDSA_CONTEXT_MAX
// bytes that says what the signature is for; a signature verifies only
// under the context it was made with. To ask for one under a longer
// context is a mistake of the caller, which an assertion stops. msg and
// ctx may be null where their length is zero, and sig overlaps none of
// what it is made from.
//
// With addrnd, SLHDSA_ADDRND_BYTES of fresh randomness, the signature is the
// hedged one, the default of the standard. With a null pointer it is the
// deterministic one, the same for the same key, message and context.
//
// A signature that a disturbed computation produced can verify and still
// give away a one-time key inside the secret key. A caller that has to
// exclude this signs twice with the same addrnd and releases the signature
// only if the two are equal.
void slhdsa_sign(uint8_t sig[static SLHDSA_SIGNATURE_BYTES],
                 const uint8_t sk[static SLHDSA_SECRET_KEY_BYTES], const uint8_t *msg,
                 size_t msg_len, const uint8_t *ctx, size_t ctx_len, const uint8_t *addrnd);

// Returns whether sig is a signature of the message under the context and
// the public key. A signature of any length but SLHDSA_SIGNATURE_BYTES is
// not, and nothing is under a context longer than SLHDSA_CONTEXT_MAX.
bool slhdsa_verify(const uint8_t pk[static SLHDSA_PUBLIC_KEY_BYTES], const uint8_t *msg,
                   size_t msg_len, const uint8_t *ctx, size_t ctx_len, const uint8_t *sig,
                   size_t sig_len);

#endif
