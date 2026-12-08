// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// keccak.h — hashes: own Keccak-f[1600] + SHAKE128/SHAKE256/SHA3-256/SHA3-512.
// Role in Bitcoin 0.1.0: sha.cpp. All hand-rolled; XKCP (refs/xkcp) = KAT and
// bench reference only, nothing vendored into the build.
//
// Permutation paths:
//   - scalar lane-complementing ('bebigokimisa' pattern, full unrolling) —
//     default; fastest all-core, the PoW path.
//   - AVX2 4-way batch (shake128x4/shake256x4) — parallel independent hashes
//     (SLH-DSA WOTS+ chains, ML-KEM A-matrix); falls back to 4x scalar
//     without AVX2. Byte-identical to the scalar path.
//   - single-state AVX2: roadmap (C-era measurement: slower than scalar+LC
//     on this hardware, opt-in curiosity).
//
// Lanes are little-endian; lane (x,y) lives at st[x + 5*y]; lanes
// {1,2,8,12,17,20} are stored complemented (XOR-absorb is invariant under
// complement; extraction un-complements).

#ifndef FLOWCOIN_KECCAK_H
#define FLOWCOIN_KECCAK_H

#include <cstddef>
#include <cstdint>

/* ---- dispatch ---- */

// True when the CPU has AVX2 (batch path; runtime check, no cpuid asm).
bool keccak_have_avx2(void);

/* ---- one-shot ---- */

void shake128(uint8_t* out, size_t out_len, const uint8_t* in, size_t in_len);
void shake256(uint8_t* out, size_t out_len, const uint8_t* in, size_t in_len);
void sha3_256(uint8_t out[32], const uint8_t* in, size_t in_len);
void sha3_512(uint8_t out[64], const uint8_t* in, size_t in_len);

/* ---- streaming ----
 * Sponge semantics: absorb inline into the state's first rate bytes; full
 * rate blocks are absorbed immediately (XOR + permute); the remainder stays
 * in the state, not a side buffer. The domain byte + 0x80 padding is deferred
 * to the FIRST squeeze. update() after padding is an error (nonzero return).
 * squeeze(0) produces nothing.
 */

struct shake_ctx {
    uint64_t st[25];    // lanes, stored-complemented for {1,2,8,12,17,20}
    uint8_t  buf[168];  // partial block (max rate = SHAKE128's 168 B)
    size_t   buf_len;
    size_t   rate;
    uint8_t  domain;    // 0x1F shake, 0x06 sha3
    bool     padded;    // padding absorbed; state now in squeeze mode
    bool     squeezing;
    size_t   sq_off;    // bytes consumed from the current squeezed block
};

void shake_init(shake_ctx* c, size_t rate, uint8_t domain);

// Returns nonzero when called after padding started (sponge is one-way).
int shake_update(shake_ctx* c, const uint8_t* data, size_t len);

void shake_squeeze(shake_ctx* c, uint8_t* out, size_t len);

/* ---- 4-way batch (AVX2; 4x scalar fallback) ----
 * Four independent SHAKE one-shots of EQUAL lengths. out/in are four
 * contiguous blocks each (4*out_len / 4*in_len bytes). Byte-identical to
 * four separate one-shots.
 */

void shake256x4(uint8_t* out, size_t out_len, const uint8_t* in, size_t in_len);
void shake128x4(uint8_t* out, size_t out_len, const uint8_t* in, size_t in_len);

/* ---- raw permutation (bench/tests) ---- */

void keccak_permute24(uint64_t st[25]);

#endif // FLOWCOIN_KECCAK_H