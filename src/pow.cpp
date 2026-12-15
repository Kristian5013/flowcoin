// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <pow.h>

#include <chain.h>

#include <algorithm>
#include <cassert>

namespace flow {
namespace {

/**
 * The largest schedule error CalculateASERT works with. Beyond it the
 * target is pow_limit or 1 whatever the exact error, since half_life is at
 * most 2^38 seconds, and the clamp keeps error * 65536 within 64 bits.
 */
constexpr int64_t MAX_SCHEDULE_ERROR{(int64_t{1} << 47) - 1};

/**
 * time - (genesis_time + elapsed), the seconds by which a block with this
 * time is behind the schedule (ahead, if negative), clamped to
 * +-MAX_SCHEDULE_ERROR. The times are unsigned and may be far apart, so the
 * difference is built from magnitudes, none of which can overflow.
 */
int64_t ScheduleError(uint64_t time, uint64_t genesis_time, uint64_t elapsed)
{
    constexpr auto max = static_cast<uint64_t>(MAX_SCHEDULE_ERROR);
    if (time >= genesis_time) {
        const uint64_t since_genesis = time - genesis_time;
        if (since_genesis >= elapsed) return static_cast<int64_t>(std::min(since_genesis - elapsed, max));
        return -static_cast<int64_t>(std::min(elapsed - since_genesis, max));
    }
    const uint64_t before_genesis = genesis_time - time;
    if (before_genesis >= max || elapsed >= max - before_genesis) return -MAX_SCHEDULE_ERROR;
    return -static_cast<int64_t>(before_genesis + elapsed);
}

} // namespace

std::optional<arith_uint256> DeriveTarget(uint32_t bits, const uint256& pow_limit)
{
    bool negative = false;
    bool overflow = false;
    arith_uint256 target;
    target.SetCompact(bits, &negative, &overflow);
    if (negative || overflow || target == 0 || target > UintToArith256(pow_limit)) return std::nullopt;
    return target;
}

bool CheckProofOfWork(const uint256& hash, uint32_t bits, const consensus::Params& params)
{
    const std::optional<arith_uint256> target = DeriveTarget(bits, params.pow_limit);
    return target && UintToArith256(hash) <= *target;
}

arith_uint256 CalculateASERT(const arith_uint256& ref_target, int64_t schedule_error, int64_t half_life,
                             const arith_uint256& pow_limit)
{
    assert(ref_target > 0 && ref_target <= pow_limit);
    assert((pow_limit >> 224) == 0);
    assert(half_life > 0 && half_life <= int64_t{1} << 38);

    // The exponent schedule_error / half_life in 16-bit fixed point, rounded
    // toward zero as in aserti3-2d, then split into an integer part, rounded
    // down, and a fraction from 0 to 65535.
    const int64_t error = std::clamp(schedule_error, -MAX_SCHEDULE_ERROR, MAX_SCHEDULE_ERROR);
    const int64_t exponent = error * 65536 / half_life;
    const int64_t shifts = exponent >> 16;
    const uint64_t frac = static_cast<uint16_t>(exponent);

    // 65536 * 2^(frac / 65536), by a cubic within 0.013% of it; the sum
    // stays below 2^64 for every frac.
    const uint64_t factor =
        65536 + ((195'766'423'245'049 * frac + 971'821'376 * frac * frac + 5'127 * frac * frac * frac +
                  (uint64_t{1} << 47)) >>
                 48);

    // ref_target is below 2^224 and factor below 2^17, so this fits. What
    // remains is to multiply by 2^shifts and divide by 2^16.
    arith_uint256 target = ref_target * factor;
    const int64_t shift = shifts - 16;
    if (shift <= 0) {
        // A shift of 256 bits or more leaves 0.
        target >>= static_cast<unsigned int>(std::min<int64_t>(-shift, 256));
    } else if (shift >= 256 || target.bits() + static_cast<unsigned int>(shift) > 256) {
        // The target would not fit in 256 bits: it is far above pow_limit.
        target = pow_limit;
    } else {
        target <<= static_cast<unsigned int>(shift);
    }

    if (target == 0) return 1;
    return std::min(target, pow_limit);
}

uint32_t GetNextWorkRequired(const BlockIndex& prev, const consensus::Params& params)
{
    if (params.pow_no_retargeting) return prev.bits;

    assert(params.pow_target_spacing > 0 && params.pow_target_spacing <= int64_t{1} << 32);
    const BlockIndex* genesis = prev.GetAncestor(0);
    assert(genesis != nullptr);

    // The schedule puts block h at the genesis block's time plus h target
    // spacings. elapsed is below 2^63: height is below 2^31.
    const uint64_t elapsed = static_cast<uint64_t>(params.pow_target_spacing) * static_cast<uint64_t>(prev.height);
    const int64_t schedule_error = ScheduleError(prev.time, genesis->time, elapsed);

    arith_uint256 ref_target;
    ref_target.SetCompact(genesis->bits);
    const arith_uint256 pow_limit = UintToArith256(params.pow_limit);
    return CalculateASERT(ref_target, schedule_error, params.asert_half_life, pow_limit).GetCompact();
}

} // namespace flow
