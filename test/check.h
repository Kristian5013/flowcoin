// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#ifndef TEST_CHECK_H
#define TEST_CHECK_H

#include <stddef.h>
#include <stdint.h>

// The checks tests are made of. A failed check prints where it is and the
// test carries on, so one run reports every failure.

extern unsigned long check_count;
extern unsigned long check_failures;

void check_true(bool condition, const char *expression, const char *file, int line);
void check_bytes(const uint8_t *actual, const uint8_t *expected, size_t len,
                 const char *expression, const char *file, int line);

#define CHECK(condition) check_true(condition, #condition, __FILE__, __LINE__)

// Checks that two byte strings of the given length are equal, and prints
// both if they are not.
#define CHECK_BYTES(actual, expected, len)                                                         \
    check_bytes(actual, expected, len, #actual " == " #expected, __FILE__, __LINE__)

// Decodes a string of hexadecimal digits into out and returns the number
// of bytes. The string must describe at most `capacity` whole bytes.
size_t unhex(uint8_t *out, size_t capacity, const char *hex);

// Fills out with the bytes every test hashes prefixes of: byte i is
// 167 * i + 13 modulo 256. The scripts that write the known answers use
// the same pattern.
void fill_pattern(uint8_t *out, size_t len);

#endif
