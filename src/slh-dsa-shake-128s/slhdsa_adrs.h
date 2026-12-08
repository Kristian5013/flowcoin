// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// slhdsa_adrs.h — ADRS: 32 B, big-endian u32 fields (FIPS 205 Section 4.3).
//   a[0:4] layer | a[4:8] zero | a[8:16] tree | a[16:20] type |
//   a[20:24] keypair | a[24:28] height / WOTS+ chain | a[28:32] tidx / hash.
// Header-only: the setters are tiny inline field writes.
#ifndef FLOWCOIN_SLHDSA_ADRS_H
#define FLOWCOIN_SLHDSA_ADRS_H

#include <cstdint>
#include <cstring>

struct adrs_t {
    uint32_t u32[8]; // fields stored big-endian
};

static inline uint32_t be32(uint32_t x)
{
    return (x >> 24) | ((x >> 8) & 0xFF00u) | ((x << 8) & 0xFF0000u) | (x << 24);
}

static inline void adrs_zero(adrs_t* a) { std::memset(a, 0, sizeof(*a)); }

static inline void adrs_set_layer(adrs_t* a, uint32_t x) { a->u32[0] = be32(x); }

static inline void adrs_set_tree(adrs_t* a, uint64_t x)
{
    a->u32[1] = 0; // a[4:8] always zero
    a->u32[2] = be32(uint32_t(x >> 32));
    a->u32[3] = be32(uint32_t(x));
}

static inline void adrs_set_type(adrs_t* a, uint32_t y) { a->u32[4] = be32(y); }

static inline void adrs_set_type_and_clear(adrs_t* a, uint32_t y)
{
    a->u32[4] = be32(y);
    a->u32[5] = a->u32[6] = a->u32[7] = 0;
}

static inline void adrs_set_type_and_clear_not_kp(adrs_t* a, uint32_t y)
{
    a->u32[4] = be32(y);
    a->u32[6] = a->u32[7] = 0;
}

static inline void adrs_set_keypair(adrs_t* a, uint32_t x) { a->u32[5] = be32(x); }
static inline void adrs_set_height(adrs_t* a, uint32_t x) { a->u32[6] = be32(x); }
static inline void adrs_set_chain(adrs_t* a, uint32_t x) { a->u32[6] = be32(x); }
static inline void adrs_set_tidx(adrs_t* a, uint32_t x) { a->u32[7] = be32(x); }

#endif // FLOWCOIN_SLHDSA_ADRS_H