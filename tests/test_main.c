#include <stdio.h>

#include "test_harness.h"

void test_shake256_vectors(void);
void test_shake128_vectors(void);
void test_shake_multiblock_inputs(void);
void test_shake_argument_checks(void);
void test_shake_rate_boundaries(void);
void test_shake_long_squeeze(void);
void test_shake_batch_parity(void);
void test_shake_batch_vectors_and_errors(void);

int main(void)
{
    static const struct {
        const char *name;
        void (*run)(void);
    } tests[] = {
        {"crypto/shake256_vectors", test_shake256_vectors},
        {"crypto/shake128_vectors", test_shake128_vectors},
        {"crypto/shake_multiblock_inputs", test_shake_multiblock_inputs},
        {"crypto/shake_argument_checks", test_shake_argument_checks},
        {"crypto/shake_rate_boundaries", test_shake_rate_boundaries},
        {"crypto/shake_long_squeeze", test_shake_long_squeeze},
        {"crypto/shake_batch_parity", test_shake_batch_parity},
        {"crypto/shake_batch_vectors_and_errors",
         test_shake_batch_vectors_and_errors},
    };
    size_t passed = 0;
    size_t index;

    for (index = 0; index < sizeof(tests) / sizeof(tests[0]); ++index) {
        int failures_before = fc_test_failures;
        tests[index].run();
        if (fc_test_failures == failures_before) {
            printf("PASS %s\n", tests[index].name);
            ++passed;
        } else {
            printf("FAILED %s\n", tests[index].name);
        }
    }

    printf("%zu/%zu tests passed, %d checks, %d failures\n",
           passed, sizeof(tests) / sizeof(tests[0]), fc_test_checks,
           fc_test_failures);
    return fc_test_failures == 0 ? 0 : 1;
}
