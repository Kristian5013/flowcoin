// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "chain/work.h"

#include <assert.h>
#include <string.h>

// The two parts of a form: how many bytes the target has, and its three
// highest bytes as a number. Returns whether they are the form of a
// target.
static bool work_parts(uint32_t form, size_t *len, uint32_t *high)
{
    *len = form >> 24;
    *high = form & 0xffffff;
    return *len >= 3 && *len <= WORK_BYTES && *high >= 0x010000;
}

bool work_target(uint8_t target[static WORK_BYTES], uint32_t form)
{
    size_t len;
    uint32_t high;

    if (!work_parts(form, &len, &high)) {
        return false;
    }
    memset(target, 0, WORK_BYTES);
    target[WORK_BYTES - len] = (uint8_t)(high >> 16);
    target[WORK_BYTES - len + 1] = (uint8_t)(high >> 8);
    target[WORK_BYTES - len + 2] = (uint8_t)high;
    return true;
}

bool work_proves(const uint8_t id[static WORK_BYTES], uint32_t form)
{
    uint8_t target[WORK_BYTES];

    return work_target(target, form) && memcmp(id, target, WORK_BYTES) <= 0;
}

uint32_t work_change(uint32_t form, uint64_t seconds, uint32_t intervals, uint32_t limit)
{
    size_t len;
    size_t limit_len;
    uint32_t high;
    uint32_t limit_high;
    const bool forms = work_parts(form, &len, &high) && work_parts(limit, &limit_len, &limit_high);

    assert(forms && intervals != 0 && intervals <= WORK_PERIOD);

    const uint64_t meant = (uint64_t)intervals * WORK_SPACING;

    if (seconds < meant / 4) {
        seconds = meant / 4;
    }
    if (seconds > meant * 4) {
        seconds = meant * 4;
    }
    // The three bytes times the seconds, over the seconds that were meant,
    // with two more bytes below them: at least 2^30, and below 2^42 as
    // the numbers are bounded. Its highest three bytes are those of the
    // new target, whose lowest byte lies two bytes above the lowest of
    // this number where the old target's lay under its three.
    uint64_t scaled = (uint64_t)high * seconds * 65536 / meant;
    size_t bytes = 0;

    for (uint64_t left = scaled; left != 0; left >>= 8) {
        bytes++;
    }
    // The new target has `bytes` bytes more than those under the three
    // bytes of the old one, and two fewer.
    const size_t grown = len - 3 + bytes;

    if (grown < 5) {
        return WORK_HARDEST;
    }
    const uint32_t changed = ((uint32_t)(grown - 2) << 24) + (uint32_t)(scaled >> 8 * (bytes - 3));

    // The forms stand in the order of their targets, and what would be
    // the form of a target of more than 64 bytes is above every limit.
    return changed > limit ? limit : changed;
}

void work_of(uint8_t work[static WORK_BYTES], uint32_t form)
{
    size_t len;
    uint32_t high;
    const bool is_form = work_parts(form, &len, &high);
    uint64_t rest = 0;

    assert(is_form);
    // 2^512 over the target is a one with as many bytes of zeros after it
    // as 64 has more than the bytes under the three of the target, over
    // these three: divided as on paper, a byte at a time from the
    // highest. The byte of 2^512 itself gives no byte of the result,
    // which is below it.
    for (size_t i = 0; i <= WORK_BYTES; i++) {
        rest = (rest << 8) + (i == len - 3);
        if (i != 0) {
            work[i - 1] = (uint8_t)(rest / high);
        }
        rest %= high;
    }
}

bool work_add(uint8_t total[static WORK_BYTES], const uint8_t work[static WORK_BYTES])
{
    uint8_t sum[WORK_BYTES];
    unsigned carried = 0;

    for (size_t i = WORK_BYTES; i-- > 0;) {
        carried += (unsigned)total[i] + work[i];
        sum[i] = (uint8_t)carried;
        carried >>= 8;
    }
    if (carried != 0) {
        return false;
    }
    memcpy(total, sum, sizeof sum);
    return true;
}
