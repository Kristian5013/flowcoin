// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Scalar Keccak-p[1600, 24] for x86-64 with BMI1/BMI2. This file is compiled
// with -mbmi -mbmi2: chi becomes ANDN + XOR and the rotations become RORX
// (non-destructive, so no extra register copies).

#include <crypto/keccak_impl.h>
#include <crypto/keccak_scalar.h>

namespace flow::crypto::keccak_detail {

// Plain chi (ANDN), all 24 rounds expanded inline.
void F1600Bmi2(uint64_t* st) noexcept
{
    KeccakF1600Scalar</*LANE_COMPLEMENTING=*/false, RoundLayout::FULL>(st);
}

size_t AbsorbBmi2(uint64_t* st, size_t rate_lanes, const uint8_t* data, size_t len) noexcept
{
    return KeccakAbsorb</*LANE_COMPLEMENTING=*/false, RoundLayout::FULL>(st, rate_lanes, data, len);
}

} // namespace flow::crypto::keccak_detail
