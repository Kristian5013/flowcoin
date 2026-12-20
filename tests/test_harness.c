#include <stdio.h>

#include "test_harness.h"

int fc_test_checks = 0;
int fc_test_failures = 0;

void fc_test_fail(const char *file, int line, const char *expression)
{
    ++fc_test_failures;
    printf("FAIL %s:%d: %s\n", file, line, expression);
}

void fc_test_fail_eq(const char *file, int line, const char *expression,
                     unsigned long long expected, unsigned long long actual)
{
    ++fc_test_failures;
    printf("FAIL %s:%d: %s (expected %llu, got %llu)\n", file, line, expression,
           expected, actual);
}
