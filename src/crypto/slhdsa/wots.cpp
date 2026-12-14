// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <crypto/slhdsa/wots.h>

#include <crypto/slhdsa/encoding.h>

#include <algorithm>
#include <cstring>

namespace flow::crypto::slhdsa::detail {
namespace {

/**
 * Advance the WOTS_LEN chains in x (chain, algorithm 5, in place): chain i
 * is at hash index start[i] and needs steps[i] < W applications of F.
 * adrs: type WOTS_HASH, key pair set. Every way works on one chain at a
 * time and takes the next untouched chain when its own is done; the
 * longest chains go first, so that the ways run out of work together.
 */
template <unsigned WAYS>
void Chains(Hasher<WAYS>& hasher, const Address& adrs, uint8_t* x, const uint32_t* start,
            const uint32_t* steps) noexcept
{
    uint32_t order[WOTS_LEN];
    uint32_t count = 0;
    for (uint32_t s = W - 1; s > 0; --s) {
        for (uint32_t i = 0; i < WOTS_LEN; ++i) {
            if (steps[i] == s) order[count++] = i;
        }
    }
    uint32_t chain[WAYS], pos[WAYS], end[WAYS];
    uint32_t next = 0;
    // Give way j the next chain; false (and j idle) if none is left.
    auto assign = [&](unsigned j) {
        if (next == count) {
            pos[j] = end[j] = 0;
            return false;
        }
        const uint32_t i = order[next++];
        chain[j] = i;
        pos[j] = start[i];
        end[j] = start[i] + steps[i];
        return true;
    };
    unsigned busy = 0;
    for (unsigned j = 0; j < WAYS; ++j) busy += assign(j);
    while (busy > 0) {
        hasher.BeginF(adrs);
        for (unsigned j = 0; j < WAYS; ++j) {
            if (pos[j] == end[j]) continue;
            hasher.SetLane(INDEX_LANE, j, Address::IndexLane(chain[j], pos[j]));
            hasher.SetInput(j, 0, x + chain[j] * N, N_LANES);
        }
        hasher.Permute();
        for (unsigned j = 0; j < WAYS; ++j) {
            if (pos[j] == end[j]) continue;
            hasher.Output(j, x + chain[j] * N);
            if (++pos[j] == end[j] && !assign(j)) --busy;
        }
    }
}

} // namespace

void WotsDigits(const uint8_t* msg, uint32_t digits[WOTS_LEN]) noexcept
{
    Base2b(msg, LOG_W, WOTS_LEN1, digits);
    uint32_t csum = 0;
    for (unsigned i = 0; i < WOTS_LEN1; ++i) csum += W - 1 - digits[i];
    csum <<= (8 - (WOTS_LEN2 * LOG_W) % 8) % 8;
    constexpr size_t CSUM_BYTES{(WOTS_LEN2 * LOG_W + 7) / 8};
    uint8_t csum_bytes[CSUM_BYTES];
    for (size_t i = 0; i < CSUM_BYTES; ++i) {
        csum_bytes[i] = static_cast<uint8_t>(csum >> (8 * (CSUM_BYTES - 1 - i)));
    }
    Base2b(csum_bytes, LOG_W, WOTS_LEN2, digits + WOTS_LEN1);
}

template <unsigned WAYS>
void WotsLeaves(Hasher<WAYS>& hasher, const Address& adrs, uint32_t first, uint8_t* leaves) noexcept
{
    // Each chain starts from its secret value, PRF with a WOTS_PRF address,
    // followed by W - 1 applications of F (chain, algorithm 5).
    uint64_t prf_types[WAYS], hash_types[WAYS], pk_types[WAYS];
    for (unsigned j = 0; j < WAYS; ++j) {
        prf_types[j] = Address::TypeLane(AddressType::WOTS_PRF, first + j);
        hash_types[j] = Address::TypeLane(AddressType::WOTS_HASH, first + j);
        pk_types[j] = Address::TypeLane(AddressType::WOTS_PK, first + j);
    }
    // ADRS || chain ends of every key pair as rows: the input of T_len at
    // the end of wots_pkGen, without PK.seed.
    constexpr size_t PK_LANES{MSG_LANE + WOTS_LEN * N_LANES};
    alignas(64) uint64_t pk_rows[WAYS * PK_LANES];

    for (uint32_t chain = 0; chain < WOTS_LEN; ++chain) {
        hasher.BeginF(adrs);
        hasher.SetRowFrom(TYPE_LANE, prf_types);
        hasher.SetRow(INDEX_LANE, Address::IndexLane(chain, 0));
        hasher.SetSecretSeedInput();
        hasher.Permute();
        for (uint32_t hash = 0; hash < W - 1; ++hash) {
            hasher.BeginNextF(adrs);
            hasher.SetRowFrom(TYPE_LANE, hash_types);
            hasher.SetRow(INDEX_LANE, Address::IndexLane(chain, hash));
            hasher.Permute();
        }
        std::memcpy(pk_rows + WAYS * (MSG_LANE + chain * N_LANES), hasher.OutputRows(),
                    WAYS * N_LANES * sizeof(uint64_t));
    }
    FillRow<WAYS>(pk_rows, ADRS_LANE, adrs.Lane(0));
    FillRow<WAYS>(pk_rows, ADRS_LANE + 1, adrs.Lane(1));
    std::memcpy(pk_rows + WAYS * TYPE_LANE, pk_types, sizeof(pk_types));
    FillRow<WAYS>(pk_rows, INDEX_LANE, 0);
    hasher.TRows(pk_rows, PK_LANES, leaves);
}

template <unsigned WAYS>
void WotsSign(Hasher<WAYS>& hasher, const Address& adrs, const uint8_t* msg, uint8_t* sig) noexcept
{
    uint32_t digits[WOTS_LEN];
    WotsDigits(msg, digits);
    Address sk_adrs = adrs;
    sk_adrs.SetTypeAndClear(AddressType::WOTS_PRF);
    sk_adrs.SetKeyPair(adrs.KeyPair());
    for (uint32_t first = 0; first < WOTS_LEN; first += WAYS) {
        const unsigned ways = std::min<uint32_t>(WAYS, WOTS_LEN - first);
        hasher.BeginF(sk_adrs);
        for (unsigned j = 0; j < ways; ++j) hasher.SetLane(INDEX_LANE, j, Address::IndexLane(first + j, 0));
        hasher.SetSecretSeedInput();
        hasher.Permute();
        for (unsigned j = 0; j < ways; ++j) hasher.Output(j, sig + (first + j) * N);
    }
    constexpr uint32_t FROM_START[WOTS_LEN]{};
    Chains(hasher, adrs, sig, FROM_START, digits);
}

template <unsigned WAYS>
void WotsPkFromSig(Hasher<WAYS>& hasher, const Address& adrs, const uint8_t* sig, const uint8_t* msg,
                   uint8_t* pk) noexcept
{
    uint32_t digits[WOTS_LEN], steps[WOTS_LEN];
    WotsDigits(msg, digits);
    for (unsigned i = 0; i < WOTS_LEN; ++i) steps[i] = W - 1 - digits[i];
    uint8_t ends[WOTS_SIG_SIZE];
    std::memcpy(ends, sig, sizeof(ends));
    Chains(hasher, adrs, ends, digits, steps);
    Address pk_adrs = adrs;
    pk_adrs.SetTypeAndClear(AddressType::WOTS_PK);
    pk_adrs.SetKeyPair(adrs.KeyPair());
    hasher.T(pk_adrs, ends, sizeof(ends), pk);
}

#define INSTANTIATE_WOTS(WAYS)                                                                              \
    template void WotsLeaves<WAYS>(Hasher<WAYS>&, const Address&, uint32_t, uint8_t*) noexcept;            \
    template void WotsSign<WAYS>(Hasher<WAYS>&, const Address&, const uint8_t*, uint8_t*) noexcept;        \
    template void WotsPkFromSig<WAYS>(Hasher<WAYS>&, const Address&, const uint8_t*, const uint8_t*,       \
                                      uint8_t*) noexcept;
FLOWCOIN_SLHDSA_FOR_EACH_WIDTH(INSTANTIATE_WOTS)
#undef INSTANTIATE_WOTS

} // namespace flow::crypto::slhdsa::detail
