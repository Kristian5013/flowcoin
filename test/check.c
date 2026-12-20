// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "check.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

unsigned long check_count;
unsigned long check_failures;

void check_true(bool condition, const char *expression, const char *file, int line)
{
    check_count++;
    if (!condition) {
        check_failures++;
        printf("%s:%d: check failed: %s\n", file, line, expression);
    }
}

static void print_bytes(const char *label, const uint8_t *bytes, size_t len)
{
    printf("  %s ", label);
    for (size_t i = 0; i < len; i++) {
        printf("%02x", bytes[i]);
    }
    printf("\n");
}

void check_bytes(const uint8_t *actual, const uint8_t *expected, size_t len,
                 const char *expression, const char *file, int line)
{
    check_count++;
    if (len != 0 && memcmp(actual, expected, len) != 0) {
        check_failures++;
        printf("%s:%d: check failed: %s\n", file, line, expression);
        print_bytes("actual  ", actual, len);
        print_bytes("expected", expected, len);
    }
}

static unsigned hex_digit(char digit)
{
    if (digit >= '0' && digit <= '9') {
        return (unsigned)(digit - '0');
    }
    assert(digit >= 'a' && digit <= 'f');
    return (unsigned)(digit - 'a') + 10;
}

size_t unhex(uint8_t *out, size_t capacity, const char *hex)
{
    const size_t len = strlen(hex) / 2;

    assert(strlen(hex) % 2 == 0 && len <= capacity);
    for (size_t i = 0; i < len; i++) {
        out[i] = (uint8_t)(hex_digit(hex[2 * i]) << 4 | hex_digit(hex[2 * i + 1]));
    }
    return len;
}

void fill_pattern(uint8_t *out, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        out[i] = (uint8_t)(167 * i + 13);
    }
}
