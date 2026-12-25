#!/usr/bin/env python3
# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit.

"""Writes vectors.h, the known answers of the tests of the proof of work.

The answers are from a model that shares nothing with the code under test:
a target is a whole number of Python, as large as it is, and the rule by
which it changes is the words of work.h, a multiplication and a division
of whole numbers that are not rounded until the result is written in its
four bytes.

Usage: vectors.py > vectors.h
"""

from hashlib import shake_256

PERIOD = 2016
SPACING = 600
HARDEST = 0x03010000


def target_of(form):
    """The target that four bytes stand for, or None."""
    length, high = form >> 24, form & 0xffffff
    if not 3 <= length <= 64 or high < 0x010000:
        return None
    return high << 8 * (length - 3)


def form_of(target):
    """The four bytes of the target that is the highest three bytes of a
    number, or None for a number of more than 512 bits."""
    length = (target.bit_length() + 7) // 8
    if length < 3:
        return HARDEST
    if length > 64:
        return None
    return length << 24 | target >> 8 * (length - 3)


def change(form, seconds, intervals, limit):
    meant = intervals * SPACING
    seconds = min(max(seconds, meant // 4), meant * 4)
    changed = form_of(target_of(form) * seconds // meant)
    return limit if changed is None or changed > limit else changed


def work(form):
    return (2 ** 512 // target_of(form)).to_bytes(64, "big")


class Drawn:
    """Bytes of SHAKE256, to draw cases from."""

    def __init__(self, label):
        self.bytes = shake_256(label).digest(1 << 16)
        self.at = 0

    def below(self, limit):
        value = int.from_bytes(self.bytes[self.at:self.at + 8], "little")
        self.at += 8
        return value % limit

    def one_of(self, choices):
        return choices[self.below(len(choices))]


def drawn_form(drawn, lengths=None):
    length = drawn.one_of(lengths or [3, 4, 5, 6, 30, 31, 32, 33, 62, 63, 64])
    high = drawn.one_of([0x010000, 0x010001, 0x7fffff, 0x800000, 0xffffff,
                         0x010000 + drawn.below(0xff0000)])
    return length << 24 | high


FORMS = [length << 24 | high for length in (3, 4, 5, 32, 63, 64)
         for high in (0x010000, 0x010001, 0x7fffff, 0x800000, 0xabcdef, 0xffffff)]
NOT_FORMS = [0, 0x00ffffff, 0x01ffffff, 0x02ffffff, 0x02010000, 0x0300ffff, 0x03000000,
             0x20000001, 0x4000ffff, 0x41010000, 0x41ffffff, 0x80800000, 0xffffffff]

# Changes that are written by hand: the form, the seconds, the intervals
# and the limit.
TOP = 0x40ffffff
TWO_WEEKS = PERIOD * SPACING
CHANGES = [
    # The time that was meant leaves a target as it is.
    (0x20abcdef, TWO_WEEKS, PERIOD, TOP),
    (0x20abcdef, 2015 * SPACING, 2015, TOP),
    (0x03010000, TWO_WEEKS, PERIOD, TOP),
    (0x40ffffff, TWO_WEEKS, PERIOD, TOP),
    # Half the time and twice the time, also across a byte.
    (0x20800000, TWO_WEEKS // 2, PERIOD, TOP),
    (0x20010000, TWO_WEEKS // 2, PERIOD, TOP),
    (0x2000ff00 | 0x010000, TWO_WEEKS * 2, PERIOD, TOP),
    (0x20ffffff, TWO_WEEKS * 2, PERIOD, TOP),
    (0x20800000, TWO_WEEKS * 2, PERIOD, TOP),
    # A second more and a second less.
    (0x20abcdef, TWO_WEEKS + 1, PERIOD, TOP),
    (0x20abcdef, TWO_WEEKS - 1, PERIOD, TOP),
    # A quarter of the time, and four times: a second either side of each,
    # no time at all, and more than a number of 32 bits holds.
    (0x20abcdef, TWO_WEEKS // 4 - 1, PERIOD, TOP),
    (0x20abcdef, TWO_WEEKS // 4, PERIOD, TOP),
    (0x20abcdef, TWO_WEEKS // 4 + 1, PERIOD, TOP),
    (0x20abcdef, TWO_WEEKS * 4 - 1, PERIOD, TOP),
    (0x20abcdef, TWO_WEEKS * 4, PERIOD, TOP),
    (0x20abcdef, TWO_WEEKS * 4 + 1, PERIOD, TOP),
    (0x20abcdef, 0, PERIOD, TOP),
    (0x20abcdef, 2 ** 32, PERIOD, TOP),
    (0x20abcdef, 2 ** 64 - 1, PERIOD, TOP),
    # The first period, of one interval less, and a period of one.
    (0x20abcdef, 2015 * SPACING // 2, 2015, TOP),
    (0x20abcdef, 2015 * SPACING // 4 - 1, 2015, TOP),
    (0x20abcdef, 2015 * SPACING * 4 + 1, 2015, TOP),
    (0x20abcdef, 2016 * SPACING, 2015, TOP),
    (0x20abcdef, 600, 1, TOP),
    (0x20abcdef, 1200, 1, TOP),
    (0x20abcdef, 150, 1, TOP),
    (0x20abcdef, 149, 1, TOP),
    (0x20abcdef, 2401, 1, TOP),
    # Seconds that are a quarter rounded down: 7 intervals are 4200, and
    # 3 are 1800.
    (0x20abcdef, 1049, 7, TOP),
    (0x20abcdef, 1050, 7, TOP),
    (0x20abcdef, 1051, 7, TOP),
    (0x20abcdef, 449, 3, TOP),
    (0x20abcdef, 450, 3, TOP),
    # Up to the limit, and not beyond it.
    (0x20abcdef, TWO_WEEKS * 2, PERIOD, 0x20ffffff),
    (0x207fffff, TWO_WEEKS * 2, PERIOD, 0x20fffffe),
    (0x207fffff, TWO_WEEKS * 2, PERIOD, 0x20fffffd),
    (0x207fffff, TWO_WEEKS * 2, PERIOD, 0x20ffffff),
    (0x20ffffff, TWO_WEEKS * 4, PERIOD, 0x21010000),
    (0x20ffffff, TWO_WEEKS * 4, PERIOD, 0x2103ffff),
    (0x20ffffff, TWO_WEEKS * 4, PERIOD, 0x2103fffb),
    (0x20ffffff, TWO_WEEKS * 4, PERIOD, 0x2103fffc),
    (0x40ffffff, TWO_WEEKS * 4, PERIOD, TOP),
    (0x40400000, TWO_WEEKS * 4, PERIOD, TOP),
    (0x403fffff, TWO_WEEKS * 4, PERIOD, TOP),
    (0x40ffffff, TWO_WEEKS + 1, PERIOD, TOP),
    (0x3fffffff, TWO_WEEKS * 4, PERIOD, TOP),
    (0x3f400000, TWO_WEEKS * 4, PERIOD, 0x40010000),
    # Down to the lowest target that has a form.
    (0x03010000, TWO_WEEKS // 4, PERIOD, TOP),
    (0x03010000, TWO_WEEKS - 1, PERIOD, TOP),
    (0x03030000, TWO_WEEKS // 4, PERIOD, TOP),
    (0x03040000, TWO_WEEKS // 4, PERIOD, TOP),
    (0x0303ffff, TWO_WEEKS // 4, PERIOD, TOP),
    (0x04010000, TWO_WEEKS // 4, PERIOD, TOP),
    (0x0400ffff | 0x010000, TWO_WEEKS // 4, PERIOD, TOP),
    (0x05010000, TWO_WEEKS // 4, PERIOD, TOP),
    (0x03ffffff, TWO_WEEKS * 4, PERIOD, TOP),
    (0x04ffffff, TWO_WEEKS * 4, PERIOD, TOP),
    (0x03010000, TWO_WEEKS * 4, PERIOD, 0x03010000),
]
DRAWN = 300


def c_hex(data):
    text = data.hex()
    return "\n     ".join(f'"{text[i:i + 88]}"' for i in range(0, len(text), 88))


def main():
    for form in FORMS:
        assert form_of(target_of(form)) == form
    for form in NOT_FORMS:
        assert target_of(form) is None
    drawn = Drawn(b"FlowCoin work test changes")
    changes = list(CHANGES)
    for _ in range(DRAWN):
        intervals = drawn.one_of([PERIOD, PERIOD, 2015, 1, 2, 3, 7, 1000])
        meant = intervals * SPACING
        seconds = drawn.one_of([drawn.below(5 * meant), drawn.below(meant // 2),
                                meant // 4 + drawn.below(4 * meant)])
        form = drawn_form(drawn)
        limit = drawn.one_of([TOP, drawn_form(drawn), form, drawn_form(drawn, [form >> 24]),
                              drawn_form(drawn, [min(64, (form >> 24) + 1)])])
        changes.append((form, seconds, intervals, limit))
    kinds = {"same": 0, "limit": 0, "hardest": 0, "other": 0}
    for form, seconds, intervals, limit in changes:
        changed = change(form, seconds, intervals, limit)
        assert target_of(changed) is not None
        kinds["same" if changed == form else "limit" if changed == limit else
              "hardest" if changed == HARDEST else "other"] += 1
    assert all(count > 5 for count in kinds.values()), kinds

    print("""// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

// Known answers for the tests of the proof of work, written by vectors.py:
// do not edit. The model there computes with whole numbers of any size.

#ifndef TEST_WORK_VECTORS_H
#define TEST_WORK_VECTORS_H

#include <stddef.h>
#include <stdint.h>

// Forms of targets, each with its target and with the work of a block of
// that target, in hex.
struct work_form {
    uint32_t form;
    const char *target;
    const char *work;
};

static const struct work_form work_forms[] = {""")
    for form in FORMS:
        print("    {0x%08x,\n     %s,\n     %s}," % (
            form, c_hex(target_of(form).to_bytes(64, "big")), c_hex(work(form))))
    print("""};

// Four bytes that are the form of no target.
static const uint32_t work_not_forms[] = {""")
    for start in range(0, len(NOT_FORMS), 7):
        print("    " + ", ".join("0x%08x" % form for form in NOT_FORMS[start:start + 7]) + ",")
    print("""};

// The target that follows a period: the form of the period's, the seconds
// that it took, its intervals, the limit, and the form that follows.
struct work_changed {
    uint32_t form;
    uint64_t seconds;
    uint32_t intervals;
    uint32_t limit;
    uint32_t changed;
};

static const struct work_changed work_changes[] = {""")
    for form, seconds, intervals, limit in changes:
        print("    {0x%08x, UINT64_C(%d), %d, 0x%08x, 0x%08x}," % (
            form, seconds, intervals, limit, change(form, seconds, intervals, limit)))
    print("""};

#endif""")


if __name__ == "__main__":
    main()
