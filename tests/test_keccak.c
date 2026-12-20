#include <string.h>

#include "crypto/keccak.h"
#include "status.h"
#include "test_harness.h"

void test_shake256_vectors(void);
void test_shake128_vectors(void);
void test_shake_multiblock_inputs(void);
void test_shake_argument_checks(void);
void test_shake_rate_boundaries(void);
void test_shake_long_squeeze(void);
void test_shake_batch_parity(void);
void test_shake_batch_vectors_and_errors(void);

static int hex_value(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static void hex_to_bytes(const char *hex, uint8_t *out, size_t out_len)
{
    size_t i;
    FC_CHECK_EQ((unsigned long long)strlen(hex),
                (unsigned long long)(out_len * 2U));
    for (i = 0; i < out_len; ++i) {
        int hi = hex_value(hex[2U * i]);
        int lo = hex_value(hex[2U * i + 1U]);
        FC_CHECK(hi >= 0 && lo >= 0);
        out[i] = (uint8_t)((hi << 4) | lo);
    }
}

/* Known-answer vectors generated independently of this implementation
 * with Python's hashlib (FIPS 202 reference behaviour). */

void test_shake256_vectors(void)
{
    static const uint8_t empty_input[] = {0};
    uint8_t output[64];
    uint8_t expected[64];

    FC_CHECK(fc_shake256(empty_input, 0U, output, 32U) == FC_OK);
    hex_to_bytes(
        "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f",
        expected, 32U);
    FC_CHECK(memcmp(output, expected, 32U) == 0);

    FC_CHECK(fc_shake256((const uint8_t *)"abc", 3U, output, 32U) == FC_OK);
    hex_to_bytes(
        "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739",
        expected, 32U);
    FC_CHECK(memcmp(output, expected, 32U) == 0);

    /* Longer output extends the same stream, it does not restart it. */
    FC_CHECK(fc_shake256((const uint8_t *)"abc", 3U, output, 64U) == FC_OK);
    hex_to_bytes(
        "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
        "d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4",
        expected, 64U);
    FC_CHECK(memcmp(output, expected, 64U) == 0);
}

void test_shake128_vectors(void)
{
    uint8_t output[64];
    uint8_t expected[64];

    FC_CHECK(fc_shake128(NULL, 0U, output, 32U) == FC_OK);
    hex_to_bytes("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
                 expected, 32U);
    FC_CHECK(memcmp(output, expected, 32U) == 0);

    FC_CHECK(fc_shake128((const uint8_t *)"abc", 3U, output, 64U) == FC_OK);
    hex_to_bytes(
        "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8"
        "44c50af32acd3f2cdd066568706f509bc1bdde58295dae3f891a9a0fca578378",
        expected, 64U);
    FC_CHECK(memcmp(output, expected, 64U) == 0);
}

void test_shake_multiblock_inputs(void)
{
    /* 256 bytes crosses the SHAKE256 rate (136) and SHAKE128 rate (168),
     * exercising absorb across block boundaries. */
    uint8_t input[256];
    uint8_t output[64];
    uint8_t expected[64];
    size_t i;

    for (i = 0; i < sizeof(input); ++i) {
        input[i] = (uint8_t)i;
    }

    FC_CHECK(fc_shake256(input, sizeof(input), output, 64U) == FC_OK);
    hex_to_bytes(
        "336c8aa7f2b08bda6bd7402cd2ea89760b7728a8b31802b80524756361165366"
        "ff8159f2f4568a2bfa286db6387895629938c2868a6421c37f988455763a75e4",
        expected, 64U);
    FC_CHECK(memcmp(output, expected, 64U) == 0);

    FC_CHECK(fc_shake128(input, sizeof(input), output, 64U) == FC_OK);
    hex_to_bytes(
        "9d32ba2aa8f40b0cdf108376d77abfd5c97f149e6ba0c9efe3499c7b3c039b0a"
        "fac641a978ef435b3d83b9712da8ea826bb38078899b3efaec77d44a0460b220",
        expected, 64U);
    FC_CHECK(memcmp(output, expected, 64U) == 0);
}

void test_shake_argument_checks(void)
{
    uint8_t output[32];

    FC_CHECK(fc_shake256(NULL, 1U, output, 32U) == FC_ERROR_INVALID_ARGUMENT);
    FC_CHECK(fc_shake256((const uint8_t *)"abc", 3U, NULL, 32U) ==
             FC_ERROR_INVALID_ARGUMENT);
    FC_CHECK(fc_shake128(NULL, 1U, output, 32U) == FC_ERROR_INVALID_ARGUMENT);
    FC_CHECK(fc_shake128((const uint8_t *)"abc", 3U, NULL, 32U) ==
             FC_ERROR_INVALID_ARGUMENT);
    /* Zero-length output needs no buffer at all. */
    FC_CHECK(fc_shake256((const uint8_t *)"abc", 3U, NULL, 0U) == FC_OK);
    FC_CHECK(fc_shake256(NULL, 0U, NULL, 0U) == FC_OK);
}

void test_shake_rate_boundaries(void)
{
    /* Inputs of exactly rate-1, rate, rate+1 bytes for both rates, plus
     * two-rate and three-rate cases. Data byte i is i % 256. */
    static const struct {
        fc_status (*run)(const uint8_t *, size_t, uint8_t *, size_t);
        size_t input_len;
        const char *expected;
    } cases[] = {
        {fc_shake256, 135, "c45dae624ad8a2f5aa7bac9d7557737fd91c96eedb70a6be5574d57a844eade0"},
        {fc_shake256, 136, "b7ff4073b3f5a8eabd6e17705ca7f6761a31058f9df781a6a47e3a3063b9d67a"},
        {fc_shake256, 137, "01d90952c642a5eb2a8fc9d713f843a45d7ac05132dddcb2efc9bebc27e37bcb"},
        {fc_shake256, 167, "989a61fbdb26d1695f841faaef850de4e5ca0095ea4c7511c54f0b0a098e8fad"},
        {fc_shake256, 168, "1687771440dbcdaa8af7049dd319414a12a702caa4809a0ded089cb659219ea4"},
        {fc_shake256, 169, "d639f47fb6b6836625c047a8240313bba11e3b7e479595b43b48ecd35cc89e9e"},
        {fc_shake256, 272, "8379a36d10791291fbc946794bf8009519fd0b2ff6c0bd99a2b014e8422abef0"},
        {fc_shake256, 336, "52b92201a0cdf86708193d269513142811650ddb0d635e793f16b72bfe265d0f"},
        {fc_shake128, 135, "d11fafa27f42a8162b8ae013535771de81722c0abc8aa2bca01825462e2f8971"},
        {fc_shake128, 136, "30bdfd69382cab028173fba7c6d53878ec18081358e52c955dc6f5d52b60b029"},
        {fc_shake128, 137, "047a94427406b3ac81270fe1c3aafe1594f121bdca236dcb2c01cd977b41ee02"},
        {fc_shake128, 167, "1e552791cc4e93a0d4a8dc47ae49228c2faa869e40e628f6ace477aec3f1ca7a"},
        {fc_shake128, 168, "f15277eb61c4908d44a2853f3cde071ae2ed7a23461fbe162a1a98cf6875059c"},
        {fc_shake128, 169, "015be3338c986d9846affa0f94b4afc2a76bc289c709e1a596ec9eccf090a773"},
    };
    uint8_t input[336];
    uint8_t output[32];
    uint8_t expected[32];
    size_t i;
    size_t case_index;

    for (i = 0; i < sizeof(input); ++i) {
        input[i] = (uint8_t)i;
    }
    for (case_index = 0; case_index < sizeof(cases) / sizeof(cases[0]);
         ++case_index) {
        FC_CHECK(cases[case_index].run(input, cases[case_index].input_len,
                                       output, sizeof(output)) == FC_OK);
        hex_to_bytes(cases[case_index].expected, expected, sizeof(expected));
        FC_CHECK(memcmp(output, expected, sizeof(expected)) == 0);
    }
}

void test_shake_long_squeeze(void)
{
    /* Outputs longer than one rate chunk exercise squeezing across
     * several permutations. Vectors from Python hashlib. */
    uint8_t output[272];
    uint8_t expected[272];

    FC_CHECK(fc_shake256(NULL, 0U, output, 272U) == FC_OK);
    hex_to_bytes(
        "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
        "d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be1"
        "41e96616fb13957692cc7edd0b45ae3dc07223c8e92937bef84bc0eab86285334"
        "9ec75546f58fb7c2775c38462c5010d846c185c15111e595522a6bcd16cf86f3d"
        "122109e3b1fdd943b6aec468a2d621a7c06c6a957c62b54dafc3be87567d6772"
        "31395f6147293b68ceab7a9e0c58d864e8efde4e1b9a46cbe854713672f5caaae"
        "314ed9083dab4b099f8e300f01b8650f1f4b1d8fcf3f3cb53fb8e9eb2ea203bd"
        "c970f50ae55428a91f7f53ac266b28419c3778a15fd248d339ede785fb7f5a1aa"
        "a96d313eacc890936c173cdcd0f",
        expected, 272U);
    FC_CHECK(memcmp(output, expected, 272U) == 0);

    FC_CHECK(fc_shake128((const uint8_t *)"abc", 3U, output, 200U) == FC_OK);
    hex_to_bytes(
        "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8"
        "44c50af32acd3f2cdd066568706f509bc1bdde58295dae3f891a9a0fca578378"
        "9a41f8611214ce612394df286a62d1a2252aa94db9c538956c717dc2bed4f232"
        "a0294c857c730aa16067ac1062f1201fb0d377cfb9cde4c63599b27f3462bba4"
        "a0ed296c801f9ff7f57302bb3076ee145f97a32ae68e76ab66c48d51675bd49ac"
        "c29082f5647584e6aa01b3f5af057805f973ff8ecb8b226ac32ada6f01c1fcd"
        "4818cb006aa5b4cd",
        expected, 200U);
    FC_CHECK(memcmp(output, expected, 200U) == 0);
}

void test_shake_batch_parity(void)
{
    /* Batch results must match the scalar path byte for byte, for
     * counts that fill AVX2 groups exactly and leave remainders. */
    static const size_t counts[] = {1, 2, 3, 4, 5, 6, 7, 8, 9};
    static const size_t input_lens[] = {0, 1, 3, 48, 135, 136, 137, 168,
                                        169, 272, 336, 1000};
    static const size_t output_lens[] = {0, 1, 32, 64, 137, 200, 272};
    uint8_t inputs[9][1000];
    uint8_t outputs[9][272];
    uint8_t reference[272];
    size_t count_index;
    size_t len_index;
    size_t out_index;
    size_t i;
    size_t j;

    for (i = 0; i < 9U; ++i) {
        for (j = 0; j < 1000U; ++j) {
            inputs[i][j] = (uint8_t)(i * 37U + j * 11U + (j >> 4));
        }
    }

    for (count_index = 0; count_index < sizeof(counts) / sizeof(counts[0]);
         ++count_index) {
        const uint8_t *in_ptrs[9];
        uint8_t *out_ptrs[9];
        size_t count = counts[count_index];

        for (i = 0; i < count; ++i) {
            in_ptrs[i] = inputs[i];
            out_ptrs[i] = outputs[i];
        }
        for (len_index = 0; len_index < sizeof(input_lens) / sizeof(input_lens[0]);
             ++len_index) {
            for (out_index = 0;
                 out_index < sizeof(output_lens) / sizeof(output_lens[0]);
                 ++out_index) {
                size_t input_len = input_lens[len_index];
                size_t output_len = output_lens[out_index];

                FC_CHECK(fc_shake256_batch(in_ptrs, input_len, out_ptrs,
                                           output_len, count) == FC_OK);
                for (i = 0; i < count; ++i) {
                    FC_CHECK(fc_shake256(inputs[i], input_len, reference,
                                         output_len) == FC_OK);
                    FC_CHECK(memcmp(outputs[i], reference, output_len) == 0);
                }
                FC_CHECK(fc_shake128_batch(in_ptrs, input_len, out_ptrs,
                                           output_len, count) == FC_OK);
                for (i = 0; i < count; ++i) {
                    FC_CHECK(fc_shake128(inputs[i], input_len, reference,
                                         output_len) == FC_OK);
                    FC_CHECK(memcmp(outputs[i], reference, output_len) == 0);
                }
            }
        }
    }
}

void test_shake_batch_vectors_and_errors(void)
{
    uint8_t outputs[4][32];
    uint8_t expected[32];
    const uint8_t *inputs[4];
    uint8_t *out_ptrs[4];
    size_t i;

    inputs[0] = NULL;
    inputs[1] = (const uint8_t *)"abc";
    inputs[2] = (const uint8_t *)"abc";
    inputs[3] = (const uint8_t *)"abc";
    for (i = 0; i < 4U; ++i) {
        out_ptrs[i] = outputs[i];
    }

    /* A NULL element with non-zero length is rejected; four valid
     * streams of "abc" must produce the known SHAKE-256 vector. */
    FC_CHECK(fc_shake256_batch(inputs, 3U, out_ptrs, 32U, 4U) ==
             FC_ERROR_INVALID_ARGUMENT);
    inputs[0] = (const uint8_t *)"abc";
    FC_CHECK(fc_shake256_batch(inputs, 3U, out_ptrs, 32U, 4U) == FC_OK);
    hex_to_bytes(
        "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739",
        expected, 32U);
    for (i = 0; i < 4U; ++i) {
        FC_CHECK(memcmp(outputs[i], expected, 32U) == 0);
    }

    FC_CHECK(fc_shake256_batch(inputs, 3U, out_ptrs, 32U, 0U) ==
             FC_ERROR_INVALID_ARGUMENT);
    FC_CHECK(fc_shake256_batch(NULL, 3U, out_ptrs, 32U, 4U) ==
             FC_ERROR_INVALID_ARGUMENT);
    FC_CHECK(fc_shake256_batch(inputs, 3U, NULL, 32U, 4U) ==
             FC_ERROR_INVALID_ARGUMENT);
    out_ptrs[2] = NULL;
    FC_CHECK(fc_shake256_batch(inputs, 3U, out_ptrs, 32U, 4U) ==
             FC_ERROR_INVALID_ARGUMENT);
}
