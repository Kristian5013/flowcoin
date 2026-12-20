#ifndef FLOWCOIN_TEST_HARNESS_H
#define FLOWCOIN_TEST_HARNESS_H

/* Minimal, dependency-free test harness.
 *
 * Tests are plain functions taking no arguments and using the CHECK macros.
 * test_main.c holds the explicit registry; there is no constructor magic,
 * so the list of tests is always visible in one place.
 */

extern int fc_test_checks;
extern int fc_test_failures;

void fc_test_fail(const char *file, int line, const char *expression);
void fc_test_fail_eq(const char *file, int line, const char *expression,
                     unsigned long long expected, unsigned long long actual);

#define FC_CHECK(condition)                                                     \
    do {                                                                        \
        ++fc_test_checks;                                                       \
        if (!(condition)) {                                                     \
            fc_test_fail(__FILE__, __LINE__, #condition);                        \
        }                                                                       \
    } while (0)

#define FC_CHECK_EQ(expected, actual)                                           \
    do {                                                                        \
        unsigned long long fc_expected_ = (unsigned long long)(expected);       \
        unsigned long long fc_actual_ = (unsigned long long)(actual);           \
        ++fc_test_checks;                                                       \
        if (fc_expected_ != fc_actual_) {                                       \
            fc_test_fail_eq(__FILE__, __LINE__, #expected " == " #actual,       \
                            fc_expected_, fc_actual_);                          \
        }                                                                       \
    } while (0)

#endif /* FLOWCOIN_TEST_HARNESS_H */
