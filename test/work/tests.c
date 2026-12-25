// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "chain/work.h"

#include "test/check.h"
#include "test/suites.h"
#include "test/work/vectors.h"

#include <stdio.h>
#include <string.h>

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

enum : size_t {
    // A number that a function writes is followed by this many bytes that
    // hold UNWRITTEN before the call. One that no longer does was written
    // by mistake.
    GUARD = 16,
};

enum { UNWRITTEN = 0x5c };

// Adds one to a number of 512 bits, or takes one from it. A number that
// has no room for that stays as it is, and false is returned.
static bool step(uint8_t number[static WORK_BYTES], bool up)
{
    for (size_t i = WORK_BYTES; i-- > 0;) {
        if (number[i] != (up ? 0xff : 0x00)) {
            number[i] = (uint8_t)(number[i] + (up ? 1 : -1));
            memset(number + i + 1, up ? 0x00 : 0xff, WORK_BYTES - 1 - i);
            return true;
        }
    }
    return false;
}

// What the forms of targets stand for, and what an identifier proves.
static void test_forms(void)
{
    uint8_t expected[WORK_BYTES];
    uint8_t target[WORK_BYTES + GUARD];
    uint8_t id[WORK_BYTES];

    for (size_t v = 0; v < COUNT(work_forms); v++) {
        const uint32_t form = work_forms[v].form;

        memset(target, UNWRITTEN, sizeof target);
        CHECK(work_target(target, form));
        CHECK(all_bytes(target + WORK_BYTES, GUARD, UNWRITTEN));
        CHECK(unhex(expected, sizeof expected, work_forms[v].target) == sizeof expected);
        CHECK_BYTES(target, expected, sizeof expected);

        // The target itself proves the work, and so does every number
        // below it; the number after it does not, nor any above.
        memcpy(id, expected, sizeof id);
        CHECK(work_proves(id, form));
        CHECK(step(id, false) && work_proves(id, form));
        memcpy(id, expected, sizeof id);
        CHECK(step(id, true) && !work_proves(id, form));
        memset(id, 0, sizeof id);
        CHECK(work_proves(id, form));
        memset(id, 0xff, sizeof id);
        CHECK(!work_proves(id, form));
        // A byte above the target's highest, and its highest byte one
        // more with nothing after it.
        if (form >> 24 < WORK_BYTES) {
            memcpy(id, expected, sizeof id);
            id[WORK_BYTES - (form >> 24) - 1] = 1;
            CHECK(!work_proves(id, form));
        }
        memset(id, 0, sizeof id);
        id[WORK_BYTES - (form >> 24)] = (uint8_t)((form >> 16 & 0xff) - 1);
        memset(id + WORK_BYTES - (form >> 24) + 1, 0xff, (form >> 24) - 1);
        CHECK(work_proves(id, form));
    }
    for (size_t v = 0; v < COUNT(work_not_forms); v++) {
        memset(target, UNWRITTEN, sizeof target);
        CHECK(!work_target(target, work_not_forms[v]));
        CHECK(all_bytes(target, sizeof target, UNWRITTEN));
        // What is no target is proved by nothing, not by the number zero.
        memset(id, 0, sizeof id);
        CHECK(!work_proves(id, work_not_forms[v]));
    }
}

// The target that follows a period.
static void test_changes(void)
{
    for (size_t v = 0; v < COUNT(work_changes); v++) {
        const struct work_changed *vector = &work_changes[v];
        const unsigned long failures = check_failures;

        CHECK(work_change(vector->form, vector->seconds, vector->intervals, vector->limit) ==
              vector->changed);
        if (check_failures != failures) {
            printf("  in change %zu: 0x%08x, %llu seconds\n", v, (unsigned)vector->form,
                   (unsigned long long)vector->seconds);
        }
    }
    // The numbers of work.h, written here once more.
    CHECK(WORK_PERIOD == 2016 && WORK_SPACING == 600 && WORK_HARDEST == 0x03010000 &&
          WORK_BYTES == 64);
}

// The work of a block, and the sum of the work of a chain.
static void test_sums(void)
{
    uint8_t expected[WORK_BYTES];
    uint8_t work[WORK_BYTES + GUARD];
    uint8_t total[WORK_BYTES + GUARD];
    uint8_t before[WORK_BYTES];

    for (size_t v = 0; v < COUNT(work_forms); v++) {
        memset(work, UNWRITTEN, sizeof work);
        work_of(work, work_forms[v].form);
        CHECK(all_bytes(work + WORK_BYTES, GUARD, UNWRITTEN));
        CHECK(unhex(expected, sizeof expected, work_forms[v].work) == sizeof expected);
        CHECK_BYTES(work, expected, sizeof expected);

        // A number and itself are twice the number: every byte one bit up.
        memset(total, UNWRITTEN, sizeof total);
        memcpy(total, work, WORK_BYTES);
        CHECK(work_add(total, work));
        CHECK(all_bytes(total + WORK_BYTES, GUARD, UNWRITTEN));
        for (size_t i = 0; i < WORK_BYTES; i++) {
            const unsigned below = i + 1 < WORK_BYTES ? work[i + 1] >> 7 : 0;
            const unsigned doubled = (unsigned)work[i] << 1 | below;

            CHECK(total[i] == (uint8_t)doubled);
        }
    }

    // A sum that goes over from every byte into the next, and one that
    // has no room: the total stays as it was.
    memset(total, 0xff, WORK_BYTES);
    total[0] = 0x7f;
    memset(work, 0, WORK_BYTES);
    work[WORK_BYTES - 1] = 1;
    CHECK(work_add(total, work));
    CHECK(total[0] == 0x80 && all_bytes(total + 1, WORK_BYTES - 1, 0));
    memset(total, 0xff, WORK_BYTES);
    memcpy(before, total, sizeof before);
    CHECK(!work_add(total, work));
    CHECK_BYTES(total, before, sizeof before);
    memset(work, 0, WORK_BYTES);
    CHECK(work_add(total, work));
    CHECK_BYTES(total, before, sizeof before);
    // The highest bytes alone over the top.
    memset(total, 0, WORK_BYTES);
    total[0] = 0x80;
    memcpy(before, total, sizeof before);
    memcpy(work, total, WORK_BYTES);
    CHECK(!work_add(total, work));
    CHECK_BYTES(total, before, sizeof before);
    work[0] = 0x7f;
    CHECK(work_add(total, work) && total[0] == 0xff);
    // A sum of bytes that differ, with a carry out of some of them.
    for (size_t i = 0; i < WORK_BYTES; i++) {
        total[i] = (uint8_t)(i == 0 ? 0 : 0x90 + i);
        work[i] = (uint8_t)(i == 0 ? 1 : 3 * i);
    }
    CHECK(work_add(total, work));
    for (size_t i = WORK_BYTES, carried = 0; i-- > 0;) {
        const size_t sum = (i == 0 ? 0 : 0x90 + i) + (i == 0 ? 1 : (3 * i) & 0xff) + carried;

        CHECK(total[i] == (uint8_t)sum);
        carried = sum >> 8;
    }
}

struct change_call {
    uint32_t form;
    uint32_t intervals;
    uint32_t limit;
};

static void run_change(void *argument)
{
    const struct change_call *call = argument;

    work_change(call->form, 600, call->intervals, call->limit);
}

static void run_of(void *argument)
{
    uint8_t work[WORK_BYTES];

    work_of(work, *(const uint32_t *)argument);
}

// What is a mistake of the caller.
static void test_refused(void)
{
    struct change_call call = {0x20abcdef, WORK_PERIOD, 0x40ffffff};
    uint32_t form = 0x20abcdef;

    CHECK(!check_aborts(run_change, &call));
    call.intervals = 1;
    CHECK(!check_aborts(run_change, &call));
    call.intervals = 0;
    CHECK(check_aborts(run_change, &call));
    call.intervals = WORK_PERIOD + 1;
    CHECK(check_aborts(run_change, &call));
    call.intervals = WORK_PERIOD;
    call.form = 0x02abcdef;
    CHECK(check_aborts(run_change, &call));
    call.form = 0x20abcdef;
    call.limit = 0x4100ffff;
    CHECK(check_aborts(run_change, &call));
    call.limit = 0x2000ffff;
    CHECK(check_aborts(run_change, &call));

    CHECK(!check_aborts(run_of, &form));
    form = 0x2000ffff;
    CHECK(check_aborts(run_of, &form));
    form = 0x41010000;
    CHECK(check_aborts(run_of, &form));
}

void test_work(void)
{
    test_forms();
    test_changes();
    test_sums();
    test_refused();
}
