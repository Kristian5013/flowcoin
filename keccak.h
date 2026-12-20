// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#ifndef KECCAK_H
#define KECCAK_H

#include <stddef.h>
#include <stdint.h>

// Keccak as standardized in FIPS 202: the Keccak-f[1600] permutation, the
// sponge built on it, and the four functions FlowCoin uses. SHAKE256 is
// the hash of the chain and of SLH-DSA; SHAKE128, SHA3-256 and SHA3-512
// are here because ML-KEM prescribes them.
//
// Every function runs the fastest code the processor features in use allow
// (see cpu.h) and returns the same bytes whichever code that is.
//
// Nothing in this module branches on or indexes by the data it hashes, so
// its timing depends only on the lengths of inputs and outputs. It does
// not erase the stack it used: a caller that hashes secrets clears what it
// must once its own operation ends.

// Applies Keccak-f[1600] to a state. Lane (x, y) of the standard is
// state[x + 5 * y].
void keccak_f1600(uint64_t state[static 25]);

// A sponge: bytes are absorbed, then bytes are squeezed. One is started by
// an _init function below.
struct keccak {
    uint64_t state[25];
    // Bytes absorbed or squeezed per permutation.
    uint8_t rate;
    // The domain separation bits of the function followed by the first bit
    // of the padding, as the byte they form.
    uint8_t suffix;
    // How many bytes of the current block have been absorbed or squeezed.
    uint8_t offset;
    bool squeezing;
};

void shake128_init(struct keccak *sponge);
void shake256_init(struct keccak *sponge);

// Absorbs len bytes. Any number of calls may precede the first squeeze,
// none may follow it. data may be null if len is zero.
void keccak_absorb(struct keccak *sponge, const uint8_t *data, size_t len);

// Squeezes the next len bytes of output. The first call ends the input;
// the bytes produced do not depend on how they are split between calls.
void keccak_squeeze(struct keccak *sponge, uint8_t *out, size_t len);

// The whole function in one call, which is faster than the same work done
// through a sponge. in may be null if in_len is zero. The input is read in
// full before any output is written, so out may overlap in.
void shake128(uint8_t *out, size_t out_len, const uint8_t *in, size_t in_len);
void shake256(uint8_t *out, size_t out_len, const uint8_t *in, size_t in_len);
void sha3_256(uint8_t out[static 32], const uint8_t *in, size_t in_len);
void sha3_512(uint8_t out[static 64], const uint8_t *in, size_t in_len);

// SHAKE of `count` inputs of one length into as many outputs of one length:
// out[k] receives what the function above gives for in[k]. This is the call
// for work that has many hashes to do at once: a processor with AVX2 works
// on four inputs at a time and one with AVX-512 on eight.
//
// An output may overlap the input it is computed from and nothing else:
// no other input and no other output. The elements of in may be null if
// in_len is zero.
void shake128_batch(uint8_t *const out[], size_t out_len, const uint8_t *const in[], size_t in_len,
                    size_t count);
void shake256_batch(uint8_t *const out[], size_t out_len, const uint8_t *const in[], size_t in_len,
                    size_t count);

// Names the code that the processor features in use select: "portable",
// "avx2" or "avx512".
const char *keccak_implementation(void);

#endif
