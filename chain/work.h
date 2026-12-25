// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#ifndef WORK_H
#define WORK_H

#include <stddef.h>
#include <stdint.h>

// The proof of work: how hard a block has to be to find, whether it was,
// and how that follows the miners.
//
// The identifier of a block is a number of 512 bits, its first byte the
// highest. A block is one only if that number is at most the target of
// the block, and whoever makes a block changes it until it is: the lower
// a target, the more tries a block takes, and a chain of blocks is as
// much work as their targets say.
//
// A target is written in four bytes, as it is in Bitcoin but without a
// sign: the highest byte says how many bytes the target has, from 3 to
// 64, and the other three are its three highest bytes, the first of them
// not zero. Every target has one such form, and the forms stand in the
// order of the targets.
//
// The target stays for WORK_PERIOD blocks and then changes by how long
// these took against WORK_SPACING seconds for each, as in Bitcoin: a
// period that took half its time halves the target. It changes by four
// times at most either way, and no target is above that of the first
// block. The time of a period is counted from the last block of the
// period before it to its own last block, so that the periods leave no
// block between them whose time counts for neither: with such a block a
// chain could say of every period that it took longer than it did.

enum : size_t {
    // A number of 512 bits: an identifier, a target, an amount of work.
    WORK_BYTES = 64,
};

enum : uint32_t {
    // The blocks that have one target, and the seconds from one block to
    // the next that the targets aim at.
    WORK_PERIOD = 2016,
    WORK_SPACING = 600,
    // The lowest target that has a form.
    WORK_HARDEST = UINT32_C(0x03010000),
};

// Writes the target that four bytes stand for, given as a number with the
// byte of the length the highest. Returns false, and writes nothing, if
// they are no form of a target.
[[nodiscard]] bool work_target(uint8_t target[static WORK_BYTES], uint32_t form);

// Whether an identifier is at most the target that `form` stands for. No
// identifier is, where `form` is no form of a target.
[[nodiscard]] bool work_proves(const uint8_t id[static WORK_BYTES], uint32_t form);

// The form of the target that follows a period. `form` is the target of
// the period, `seconds` the time from the last block before it to its
// last block, or from the first block of the chain for the first period,
// `intervals` how many blocks followed one another in that time, and
// `limit` the target of the first block of the chain. The target is
// multiplied by the seconds and divided by the seconds that so many
// intervals are meant to take, with seconds below a quarter of those
// counting as a quarter and seconds above four times as four times; what
// has no room in three bytes is cut off, and the result is at most the
// limit and at least WORK_HARDEST.
//
// form and limit are forms of targets and intervals is not zero: anything
// else is a mistake of the caller, which an assertion stops.
uint32_t work_change(uint32_t form, uint64_t seconds, uint32_t intervals, uint32_t limit);

// The work of a block with a target: how many tries a block of that
// target takes on average, 2^512 divided by the target and rounded down.
// An assertion stops what is no form of a target.
void work_of(uint8_t work[static WORK_BYTES], uint32_t form);

// Adds the work of a block to that of the chain before it. Returns false,
// and leaves the total as it was, if the sum has no room in 512 bits.
[[nodiscard]] bool work_add(uint8_t total[static WORK_BYTES],
                            const uint8_t work[static WORK_BYTES]);

#endif
