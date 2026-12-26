// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "crypto/fndsa.h"

#include "base/cpu.h"
#include "crypto/keccak.h"

#if defined(CPU_X86_64)
#include <immintrin.h>
#endif

// Verification of Falcon-1024 as version 1.2 of its specification states
// it. Each function names the algorithm or the section that it computes.
//
// A public key is a polynomial h of 1024 coefficients modulo q = 12289,
// and a signature a nonce and a polynomial s2 of small coefficients. The
// message, hashed with the nonce, is a polynomial c, and the signature
// holds if s1 = c - s2 h and s2 are short together, where the product is
// taken modulo x^1024 + 1 and q and s1 has its coefficients nearest to
// zero (algorithm 16).
//
// The product is computed by a transform. q - 1 is a multiple of 2048, so
// x^1024 + 1 has 1024 roots modulo q, and a polynomial is known by its
// values at them; the values of a product are the products of the values.
// A coefficient is held as a signed number of 16 bits that stands for its
// residue modulo q. Which of the numbers with that residue it is stays
// open wherever that saves a reduction, and each function says the range
// that it takes and the range that it leaves.
//
// The transforms and the product of two transformed polynomials are
// written twice: in portable C, and for AVX2, where one register holds
// sixteen coefficients. A back end is the list of these functions in
// struct fndsa_backend, and the two back ends return the same numbers, not
// only the same residues, so each is checked against the other number for
// number. What reads a key and a signature and what hashes is written
// once: its time is that of Keccak and of bits taken one after another.

enum : size_t {
    // n: the coefficients of a polynomial.
    FNDSA_N = 1024,
    // The bits that a coefficient of a public key is written in.
    FNDSA_H_BITS = 14,
    // The nonce of a signature, which follows its first byte, and what
    // follows the nonce: s2 in the fewest bits, then zeros.
    FNDSA_NONCE_BYTES = 40,
    FNDSA_S2_AT = 1 + FNDSA_NONCE_BYTES,
    FNDSA_S2_BYTES = FNDSA_SIGNATURE_BYTES - FNDSA_S2_AT,
    FNDSA_S2_BITS = 8 * FNDSA_S2_BYTES,
    // What a hash is squeezed in: the bytes of one permutation of SHAKE256.
    FNDSA_SQUEEZED = 136,
};

static_assert(FNDSA_PUBLIC_KEY_BYTES == 1 + FNDSA_N * FNDSA_H_BITS / 8);

// A product modulo q is computed without a division, by Montgomery's
// method: fndsa_montgomery(a) is a / R modulo q for R = 2^16. So the
// product of two numbers comes out divided by R, and wherever one of them
// is a constant, it is stored as its R-fold, which makes the product come
// out as it is.
enum {
    FNDSA_Q = 12289,
    // 1 / q modulo R, as a signed number.
    FNDSA_QINV = -12287,
    // 2^26 / q, rounded.
    FNDSA_BARRETT = 5461,
    // The constants of the last layer of the inverse transform. The
    // transform ends with a division by 1024, and the product of two
    // transformed polynomials came out divided by R: the last layer has
    // R^2 / 1024 in its two products, and the zeta of the layer in one of
    // them.
    FNDSA_UNSCALE = 3755,
    FNDSA_UNSCALE_ZETA = 983,

    // The first byte of a public key and of a signature of 1024
    // coefficients (sections 3.11.4 and 3.11.3).
    FNDSA_KEY_HEADER = 0x0a,
    FNDSA_SIGNATURE_HEADER = 0x3a,
    // The largest size of a coefficient of s2.
    FNDSA_LARGEST = 2047,
    // The largest squared norm of s1 and s2 together (table 3.3).
    FNDSA_BOUND = 70265242,
    // Two bytes of a hash give a coefficient if they are below 5 q, the
    // largest multiple of q that two bytes hold (algorithm 3).
    FNDSA_HASHED_BELOW = 5 * FNDSA_Q,
};

// Two things that the standard of C leaves to the compiler are relied on
// below, as the compilers in use define them: a conversion to a signed
// type keeps the low bits, and a shift of a negative number to the right
// keeps its sign.
static_assert((int16_t)0x18000 == -0x8000 && (int32_t)0x80000000 < 0 && -2 >> 1 == -1);

// A polynomial. For the AVX2 code it lies where a register can be loaded
// from at once.
struct fndsa_poly {
    alignas(32) int16_t c[FNDSA_N];
};

// zeta^BitRev10(i) for i = 0 to 1023, R-fold and nearest to zero, where
// zeta = 7 is a root of x^1024 + 1 modulo q: the constants of the
// transforms.
static const int16_t fndsa_zetas[FNDSA_N] = {
    4091, -4401, -1229, -1081, -5329, 4342, -6014, -2530, 1591, -5890, -2812, 5266,
    586, 5825, -4751, -2579, 1134, -5882, 1711, 965, -5190, -4615, 3743, -5847,
    -1875, -4189, 1885, 1688, 1364, -1960, -2125, -3109, -79, -6049, 997, 117,
    4783, 4407, 1549, -5217, 2829, -5831, 4431, -3412, -5145, 2564, 5664, 4042,
    -100, 432, -1538, 1237, -4679, 1534, 3983, -4426, 2181, -5981, -3569, -5719,
    4843, 1690, 14, 3872, 5569, -2921, -126, 2019, -4746, 2315, 4673, -4949,
    1553, 1156, -3888, -900, 1020, 2967, -1517, -5244, 3316, -1053, 5285, -711,
    -1652, -2203, -2796, -6109, -3012, 6130, 3323, 883, -1820, 489, 1502, 2851,
    -1228, -2560, 2742, -48, 4970, -1808, -2211, 1195, 730, 1762, 3854, 2030,
    5892, -1367, -3269, 5274, -3110, 3604, 3782, -2083, 3180, 3467, 4668, 2446,
    -4676, -2903, 834, -4586, -5453, 3403, 5351, -13, 3580, 1739, -1469, -2502,
    -2080, 4070, -39, -3764, -1888, 2749, -4951, -1715, 6040, 943, -2959, 1477,
    -5424, -2621, 3585, -5656, -144, 4063, 3684, -4609, -4101, -5387, 3533, -2482,
    6090, 727, -2190, -5286, -5344, 1949, -2558, -1730, 6057, 378, -4418, -3526,
    -3388, -3060, -3443, 4551, -2700, -625, -4659, -3468, 5680, 4956, -6038, -3901,
    -2133, -3566, 2341, 3159, 1467, 5460, -3736, -4506, 2649, 2320, -3253, -6101,
    737, 3698, 4699, 5753, -3243, 3687, 16, 914, 5186, -1758, 4552, 1964,
    3509, -3853, -4773, 5381, -1556, 3281, -5252, 1060, 2895, -5133, -3402, 5357,
    -5880, -4092, 2962, -5914, 5064, -5655, 5625, 278, 932, -2060, -3362, -4647,
    351, -2991, 237, 5858, -4597, 3146, -163, -4703, 2053, -1004, 3802, 5204,
    4602, 1748, -989, 340, 3711, 4614, 300, -1296, 5070, -2240, -673, -42,
    -4868, -1582, 5746, 5654, 3835, 5553, 1224, -3813, -3052, 3845, 250, -1080,
    4225, -5963, -2609, -35, 4136, 2778, 692, -3481, -5879, -5571, -2184, -1871,
    3759, -4933, -928, -3856, -5852, 3652, -5947, -3311, 5391, 2272, -5813, -4873,
    -3871, -1465, -303, 5733, 876, -5259, 2167, 2436, 3442, -3072, -4083, 4858,
    5964, 2746, -5111, 1434, -4900, -3410, -1628, -832, 4220, 1432, -1457, 4328,
    -3732, 1867, -2835, 2416, 3816, -3213, 686, 5393, 2523, 4339, 6115, 619,
    937, 2834, -4514, 3279, 2363, -4801, 6112, 5056, 824, -2085, -599, 1113,
    2727, -2441, 896, 2028, 5075, 2654, -1825, -4405, -120, 5434, 3070, -5889,
    -3157, -617, -136, 4520, 1273, -2550, -821, -2352, -2250, -2569, 2262, -2890,
    -1097, 315, 4511, 1158, 6061, -5538, -424, 357, -4922, 4550, 983, -3755,
    -3937, -2163, -4759, -3036, 4367, 5221, 3999, -3512, 3161, -5299, 4130, -637,
    3374, -812, 1753, 292, -3608, 2806, -1911, -101, 5800, -478, 3181, 1988,
    1024, -2949, 2477, -1361, 4582, -5539, 3619, 5503, 5233, 2463, -3819, -4639,
    -4325, -5894, 1071, 1272, 3474, -1244, 3291, -945, -3787, -2811, -2452, 1253,
    1857, -6056, 4720, -728, 6034, -2472, 3339, 1797, 2879, -6047, 5200, 2114,
    -4327, -2936, -926, 5475, 6084, -2688, 4108, -4966, -1851, -2818, 1271, 408,
    -5378, 3079, 360, -4013, -754, -3133, -3240, -750, 850, -3672, 784, -4370,
    -3955, -119, 1846, -2076, -105, -4462, -386, 5600, -2510, 1012, 721, 2784,
    -5613, -5737, 5348, 4424, -5473, -3884, -2330, 5150, 2356, 5552, 5267, 1333,
    -3488, -2628, -4981, 5788, 4910, 909, -676, 4395, -4051, -5603, 4302, 3044,
    2285, -40, 1963, -3073, 4296, -371, 695, 4371, -2496, 4884, 2411, -2059,
    2650, 841, 3890, -2058, -5041, -3784, -1093, -5601, 4059, 6060, 3686, 4722,
    -436, 5816, -5231, -5421, -1152, -4363, 4894, -5, 4102, 3908, 3610, -5764,
    -4351, -4307, -312, -5534, 537, 4562, 1623, -4062, -836, -4745, 906, -473,
    -2741, -1431, -2586, 2815, -553, -5476, -5310, 819, -3386, -6018, -1446, 348,
    -4775, -3950, -5850, 694, 852, 5659, 2781, 3716, -700, 3024, 1523, -3630,
    4114, -1551, 3303, 5885, 2978, -5000, -405, -3166, -2966, -459, 98, 2526,
    2116, 4131, -882, 1844, 3645, 3916, -4156, 2224, -1418, -4197, -2638, 5989,
    -5149, -3809, 1670, 159, -1366, 4918, 128, -4977, 725, -3132, 5006, -5896,
    3494, 6043, -1317, -6108, -451, 3423, -1775, -4621, 3693, -5631, -5384, -336,
    -2077, -367, -3188, -3924, 5110, 45, 2400, 1921, 4377, 2720, 1695, 51,
    2808, 650, 1896, -2292, -2318, -309, -4191, 4833, 4135, 4257, 5838, 4765,
    -1304, -757, 590, -91, 482, -116, 2006, -5225, -2271, 3912, -273, -1770,
    -927, -5335, 2210, 284, 5413, -5688, 3865, -1950, -1101, -6058, 517, -2725,
    -1008, 3863, 1210, 4604, -4129, -842, 153, -5085, 5763, 5089, -3041, -135,
    -541, 1354, -5617, 179, 5532, 2646, 5941, -104, 862, 3158, 477, -5010,
    5678, -4375, 4254, 302, 2893, -2175, -5399, -2729, -2642, -384, 4098, -2465,
    -2020, 1353, -1574, 5325, -6035, 3951, 1807, -5840, 5159, 1308, -3974, 3404,
    1877, 1231, 112, -5891, -565, -17, -5003, 1459, -15, -2393, 3456, 800,
    1397, -1611, 103, -4869, -4313, 936, 764, 632, -4293, -4066, -3844, -4531,
    -1419, -2718, 2508, 1946, -5765, -2131, 1044, 4338, 2457, 3641, 1659, 4139,
    4688, -2556, -1141, 3946, 2082, 5261, 2036, -439, -4653, -53, 5366, 2380,
    1399, -4569, 2100, 3217, -1377, -3391, -4711, -294, 2791, 1215, 3355, 2711,
    2267, 2004, -3721, -2113, 3214, 2337, 1750, 4729, 4997, -4874, -5974, -245,
    4374, -5132, 4844, 211, -4286, -2130, -2999, -808, 1735, 2336, 5793, -2414,
    -4097, 986, -4762, 1401, 870, 3615, -3824, 2756, -2519, 2034, -2121, 3264,
    6132, 54, 2880, 4763, -484, 3074, -4003, -2861, 4881, -5356, 1090, -2251,
    2567, 708, 893, -5824, 4962, -2265, 2090, 5718, -1546, 780, 4733, 4623,
    2134, 2087, 4802, 884, 5372, 5795, 5938, 4333, -5730, -4740, 5269, -1625,
    4252, 3260, 5917, -1475, 5768, -2306, -4193, -4498, -5489, -4798, -6017, 1907,
    -1342, -6000, -486, 6032, -840, 1171, -3088, -4356, 2479, -4319, -952, -5227,
    -3378, -5561, -5747, -4175, -3461, -5694, 3545, 4348, 4610, 2205, -5290, -4183,
    5560, -1899, -2968, 2499, 2413, -5017, -5408, -1707, -2981, -2852, 3554, 3326,
    5991, -320, 3415, -6, -2451, -226, 4332, -4459, -960, -5684, -18, 2044,
    -678, -4936, -1088, -707, 3733, -3346, -2311, 1627, -5121, 3935, 5050, 2762,
    -4793, -1906, 755, 1654, -236, 4952, -2155, 4394, -5697, -4391, -4792, -3385,
    -260, 3581, -1541, 5674, -1931, 4901, -4875, -3518, 710, -5525, -3827, -5096,
    5371, -5015, -1205, 290, -4425, -5462, -467, 2509, -5711, 4026, 5807, 1458,
    5721, 5762, 4178, 2105, -668, 4852, -3392, 2856, -779, -3025, 2520, -3513,
    -5278, 2647, 1898, -5250, 5950, -1126, 5488, -6012, -3107, -833, 633, -2243,
    -735, 5633, -2702, 2333, -5281, -5205, 5047, -5090, -2424, -3292, 569, -5899,
    -1444, -2610, -4021, -817, 4203, 1997, 2, -2958, 162, -6107, 2000, 3649,
    -2497, -5926, -4732, -6102, -3779, -2354, 5536, -3270, 3706, -280, 1452, 3067,
    5494, -2597, 4865, 6019, -5183, -2679, 4588, -2124, -6028, 5887, 2652, -2117,
    1580, -1910, 4638, -2340,
};

// a / R modulo q, in (-q, q), for a below q 2^15 in size. It is
// (a - m q) / R for the m that makes the difference a multiple of R: the
// m that is a / q modulo R, as a signed number of 16 bits. That m is
// computed in the high half of 32 bits and brought down from there with
// its sign.
static inline int16_t fndsa_montgomery(int32_t a)
{
    const int32_t m = (int32_t)((uint32_t)a * ((uint32_t)FNDSA_QINV << 16)) >> 16;

    return (int16_t)((a - m * FNDSA_Q) >> 16);
}

// a b / R modulo q, in (-q, q): of a number and a constant that is stored
// R-fold, or of two numbers at most 12864 in size.
static inline int16_t fndsa_multiply(int16_t a, int16_t b)
{
    return fndsa_montgomery((int32_t)a * b);
}

// A number with the residue of a that is at most 6145 in size, and for
// every a below 30722 in size the one that is nearest to zero.
static inline int16_t fndsa_barrett(int16_t a)
{
    const int32_t multiple = (a * FNDSA_BARRETT + (1 << 25)) >> 26;

    return (int16_t)(a - multiple * FNDSA_Q);
}

// The residue of a: in [0, q).
static inline int16_t fndsa_canonical(int16_t a)
{
    const int16_t nearest = fndsa_barrett(a);

    return (int16_t)(nearest + (FNDSA_Q & nearest >> 15));
}

// The portable back end.

static void fndsa_reduce_portable(struct fndsa_poly *f)
{
    for (size_t j = 0; j < FNDSA_N; j++) {
        f->c[j] = fndsa_barrett(f->c[j]);
    }
}

// The values of f at the roots of x^1024 + 1, in the order of the bits of
// their exponents reversed. Takes coefficients at most 6145 in size and
// leaves them at most 12864 in size.
//
// A layer adds a product to a coefficient, which is less than a tenth of
// the other coefficient of the pair and half of q together. Three layers
// take a coefficient to 28247 at most, which 16 bits still hold; then all
// are reduced.
static void fndsa_ntt_portable(struct fndsa_poly *f)
{
    size_t i = 1;
    unsigned layer = 0;

    for (size_t len = FNDSA_N / 2; len >= 1; len /= 2) {
        if (layer == 3) {
            fndsa_reduce_portable(f);
            layer = 0;
        }
        for (size_t start = 0; start < FNDSA_N; start += 2 * len) {
            const int16_t zeta = fndsa_zetas[i++];

            for (size_t j = start; j < start + len; j++) {
                const int16_t t = fndsa_multiply(f->c[j + len], zeta);

                f->c[j + len] = (int16_t)(f->c[j] - t);
                f->c[j] = (int16_t)(f->c[j] + t);
            }
        }
        layer++;
    }
}

// The polynomial with the values f, times R^2 / 1024: of a product of two
// transformed polynomials, the product of the two. Takes coefficients of
// any size and leaves them at most 8444 in size.
//
// A layer doubles the size that a sum can have. All coefficients are
// reduced before every second layer, and two layers then take a sum to
// 24580 at most.
static void fndsa_ntt_inverse_portable(struct fndsa_poly *f)
{
    size_t i = FNDSA_N - 1;
    unsigned layer = 0;

    for (size_t len = 1; len < FNDSA_N / 2; len *= 2) {
        if (layer % 2 == 0) {
            fndsa_reduce_portable(f);
        }
        for (size_t start = 0; start < FNDSA_N; start += 2 * len) {
            const int16_t zeta = fndsa_zetas[i--];

            for (size_t j = start; j < start + len; j++) {
                const int16_t t = f->c[j];

                f->c[j] = (int16_t)(t + f->c[j + len]);
                f->c[j + len] = fndsa_multiply((int16_t)(f->c[j + len] - t), zeta);
            }
        }
        layer++;
    }
    // The last layer, with the scale in its products.
    for (size_t j = 0; j < FNDSA_N / 2; j++) {
        const int16_t t = f->c[j];

        f->c[j] = fndsa_multiply((int16_t)(t + f->c[j + FNDSA_N / 2]), FNDSA_UNSCALE);
        f->c[j + FNDSA_N / 2] =
            fndsa_multiply((int16_t)(f->c[j + FNDSA_N / 2] - t), FNDSA_UNSCALE_ZETA);
    }
}

// The product of two transformed polynomials, number by number, divided
// by R. Takes coefficients at most 12864 in size and leaves them at most
// 8669 in size.
static void fndsa_pointwise_portable(struct fndsa_poly *f, const struct fndsa_poly *g)
{
    for (size_t j = 0; j < FNDSA_N; j++) {
        f->c[j] = fndsa_multiply(f->c[j], g->c[j]);
    }
}

#if defined(CPU_X86_64)

// The AVX2 back end. A polynomial is 64 registers of sixteen coefficients,
// and a lane holds what the portable code holds for its coefficient at
// the same step.

enum : size_t { FNDSA_REGISTERS = FNDSA_N / 16 };

#define FNDSA_AVX2 [[gnu::always_inline, gnu::target("avx2")]] static inline

FNDSA_AVX2 __m256i fndsa_load_avx2(const struct fndsa_poly *f, size_t i)
{
    return _mm256_load_si256((const __m256i *)&f->c[16 * i]);
}

FNDSA_AVX2 void fndsa_store_avx2(struct fndsa_poly *f, size_t i, __m256i x)
{
    _mm256_store_si256((__m256i *)&f->c[16 * i], x);
}

// fndsa_multiply for sixteen numbers, where the second factor comes with
// its product with 1 / q modulo R. The 32 bits of a product are never
// formed: the low half of each of the two that are subtracted is the same,
// so the difference of the high halves is the result.
FNDSA_AVX2 __m256i fndsa_multiply_avx2(__m256i a, __m256i b, __m256i b_qinv)
{
    const __m256i q = _mm256_set1_epi16(FNDSA_Q);
    const __m256i m = _mm256_mullo_epi16(a, b_qinv);

    return _mm256_sub_epi16(_mm256_mulhi_epi16(a, b), _mm256_mulhi_epi16(m, q));
}

// fndsa_barrett for sixteen numbers. The high half of the product with
// 2^26 / q is the product divided by 2^16, rounded down, and what the low
// half would add to it is less than one, which a division by 2^10 that
// rounds down does not see.
FNDSA_AVX2 __m256i fndsa_barrett_avx2(__m256i a)
{
    __m256i multiple = _mm256_mulhi_epi16(a, _mm256_set1_epi16(FNDSA_BARRETT));

    multiple = _mm256_srai_epi16(_mm256_add_epi16(multiple, _mm256_set1_epi16(1 << 9)), 10);
    return _mm256_sub_epi16(a, _mm256_mullo_epi16(multiple, _mm256_set1_epi16(FNDSA_Q)));
}

[[gnu::target("avx2")]] static void fndsa_reduce_avx2(struct fndsa_poly *f)
{
    for (size_t j = 0; j < FNDSA_REGISTERS; j++) {
        fndsa_store_avx2(f, j, fndsa_barrett_avx2(fndsa_load_avx2(f, j)));
    }
}

// As fndsa_ntt_portable, with the same reductions at the same layers.
//
// In the six layers of lengths 512 to 16 the two numbers of a pair lie in
// two registers. In the four that follow they lie in one: the second of a
// pair is shifted to where the first lies, the product is formed there,
// and the sum and the difference are put together again. What these
// layers compute in the places of the second numbers is not used.
[[gnu::target("avx2")]] static void fndsa_ntt_avx2(struct fndsa_poly *f)
{
    const __m256i qinv = _mm256_set1_epi16(FNDSA_QINV);
    size_t i = 1;

    for (size_t len = FNDSA_REGISTERS / 2; len >= 1; len /= 2) {
        if (len == FNDSA_REGISTERS / 16) {
            fndsa_reduce_avx2(f);
        }
        for (size_t start = 0; start < FNDSA_REGISTERS; start += 2 * len) {
            const __m256i zeta = _mm256_set1_epi16(fndsa_zetas[i++]);
            const __m256i zeta_qinv = _mm256_mullo_epi16(zeta, qinv);

            for (size_t j = start; j < start + len; j++) {
                const __m256i a = fndsa_load_avx2(f, j);
                const __m256i t =
                    fndsa_multiply_avx2(fndsa_load_avx2(f, j + len), zeta, zeta_qinv);

                fndsa_store_avx2(f, j + len, _mm256_sub_epi16(a, t));
                fndsa_store_avx2(f, j, _mm256_add_epi16(a, t));
            }
        }
    }
    for (size_t j = 0; j < FNDSA_REGISTERS; j++) {
        __m256i x = fndsa_barrett_avx2(fndsa_load_avx2(f, j));
        __m256i zeta;
        __m256i t;

        // Length 8: the halves of a register, with one zeta.
        zeta = _mm256_set1_epi16(fndsa_zetas[FNDSA_N / 16 + j]);
        t = fndsa_multiply_avx2(_mm256_permute4x64_epi64(x, 0x4e), zeta,
                                _mm256_mullo_epi16(zeta, qinv));
        x = _mm256_permute2x128_si256(_mm256_add_epi16(x, t), _mm256_sub_epi16(x, t), 0x20);

        // Length 4: the halves of either half, with a zeta for each half.
        zeta = _mm256_set_m128i(_mm_set1_epi16(fndsa_zetas[FNDSA_N / 8 + 2 * j + 1]),
                                _mm_set1_epi16(fndsa_zetas[FNDSA_N / 8 + 2 * j]));
        t = fndsa_multiply_avx2(_mm256_srli_si256(x, 8), zeta, _mm256_mullo_epi16(zeta, qinv));
        x = _mm256_blend_epi32(_mm256_add_epi16(x, t),
                               _mm256_slli_si256(_mm256_sub_epi16(x, t), 8), 0xcc);

        // Length 2: four zetas, each in the two places of the first
        // numbers of its four.
        zeta = _mm256_cvtepu16_epi64(_mm_loadu_si64(&fndsa_zetas[FNDSA_N / 4 + 4 * j]));
        zeta = _mm256_or_si256(zeta, _mm256_slli_epi32(zeta, 16));
        t = fndsa_multiply_avx2(_mm256_srli_epi64(x, 32), zeta, _mm256_mullo_epi16(zeta, qinv));
        x = _mm256_blend_epi32(_mm256_add_epi16(x, t),
                               _mm256_slli_epi64(_mm256_sub_epi16(x, t), 32), 0xaa);

        // Length 1, after the third reduction: eight zetas, each in the
        // place of the first number of its pair.
        x = fndsa_barrett_avx2(x);
        zeta = _mm256_cvtepu16_epi32(
            _mm_loadu_si128((const __m128i *)&fndsa_zetas[FNDSA_N / 2 + 8 * j]));
        t = fndsa_multiply_avx2(_mm256_srli_epi32(x, 16), zeta, _mm256_mullo_epi16(zeta, qinv));
        x = _mm256_blend_epi16(_mm256_add_epi16(x, t),
                               _mm256_slli_epi32(_mm256_sub_epi16(x, t), 16), 0xaa);
        fndsa_store_avx2(f, j, x);
    }
}

// As fndsa_ntt_inverse_portable, with the same reductions at the same
// layers: the four layers whose pairs lie in one register first, with the
// zetas of a register in the order that the table has them from its end.
[[gnu::target("avx2")]] static void fndsa_ntt_inverse_avx2(struct fndsa_poly *f)
{
    const __m256i qinv = _mm256_set1_epi16(FNDSA_QINV);
    const __m128i turned = _mm_set_epi8(1, 0, 3, 2, 5, 4, 7, 6, 9, 8, 11, 10, 13, 12, 15, 14);
    size_t i = FNDSA_N / 16 - 1;
    unsigned layer = 4;

    for (size_t j = 0; j < FNDSA_REGISTERS; j++) {
        __m256i x = fndsa_barrett_avx2(fndsa_load_avx2(f, j));
        __m256i zeta;
        __m256i b;
        __m256i product;

        // Length 1.
        zeta = _mm256_cvtepu16_epi32(_mm_shuffle_epi8(
            _mm_loadu_si128((const __m128i *)&fndsa_zetas[FNDSA_N - 8 - 8 * j]), turned));
        b = _mm256_srli_epi32(x, 16);
        product = fndsa_multiply_avx2(_mm256_sub_epi16(b, x), zeta,
                                      _mm256_mullo_epi16(zeta, qinv));
        x = _mm256_blend_epi16(_mm256_add_epi16(x, b), _mm256_slli_epi32(product, 16), 0xaa);

        // Length 2.
        zeta = _mm256_cvtepu16_epi64(_mm_shufflelo_epi16(
            _mm_loadu_si64(&fndsa_zetas[FNDSA_N / 2 - 4 - 4 * j]), 0x1b));
        zeta = _mm256_or_si256(zeta, _mm256_slli_epi32(zeta, 16));
        b = _mm256_srli_epi64(x, 32);
        product = fndsa_multiply_avx2(_mm256_sub_epi16(b, x), zeta,
                                      _mm256_mullo_epi16(zeta, qinv));
        x = _mm256_blend_epi32(_mm256_add_epi16(x, b), _mm256_slli_epi64(product, 32), 0xaa);

        // Length 4, after the second reduction.
        x = fndsa_barrett_avx2(x);
        zeta = _mm256_set_m128i(_mm_set1_epi16(fndsa_zetas[FNDSA_N / 4 - 2 - 2 * j]),
                                _mm_set1_epi16(fndsa_zetas[FNDSA_N / 4 - 1 - 2 * j]));
        b = _mm256_srli_si256(x, 8);
        product = fndsa_multiply_avx2(_mm256_sub_epi16(b, x), zeta,
                                      _mm256_mullo_epi16(zeta, qinv));
        x = _mm256_blend_epi32(_mm256_add_epi16(x, b), _mm256_slli_si256(product, 8), 0xcc);

        // Length 8.
        zeta = _mm256_set1_epi16(fndsa_zetas[FNDSA_N / 8 - 1 - j]);
        b = _mm256_permute4x64_epi64(x, 0x4e);
        product = fndsa_multiply_avx2(_mm256_sub_epi16(b, x), zeta,
                                      _mm256_mullo_epi16(zeta, qinv));
        x = _mm256_permute2x128_si256(_mm256_add_epi16(x, b), product, 0x20);
        fndsa_store_avx2(f, j, x);
    }
    for (size_t len = 1; len < FNDSA_REGISTERS / 2; len *= 2) {
        if (layer % 2 == 0) {
            fndsa_reduce_avx2(f);
        }
        for (size_t start = 0; start < FNDSA_REGISTERS; start += 2 * len) {
            const __m256i zeta = _mm256_set1_epi16(fndsa_zetas[i--]);
            const __m256i zeta_qinv = _mm256_mullo_epi16(zeta, qinv);

            for (size_t j = start; j < start + len; j++) {
                const __m256i t = fndsa_load_avx2(f, j);
                const __m256i b = fndsa_load_avx2(f, j + len);

                fndsa_store_avx2(f, j, _mm256_add_epi16(t, b));
                fndsa_store_avx2(f, j + len,
                                 fndsa_multiply_avx2(_mm256_sub_epi16(b, t), zeta, zeta_qinv));
            }
        }
        layer++;
    }
    // The last layer, with the scale in its products.
    const __m256i unscale = _mm256_set1_epi16(FNDSA_UNSCALE);
    const __m256i unscale_zeta = _mm256_set1_epi16(FNDSA_UNSCALE_ZETA);

    for (size_t j = 0; j < FNDSA_REGISTERS / 2; j++) {
        const __m256i t = fndsa_load_avx2(f, j);
        const __m256i b = fndsa_load_avx2(f, j + FNDSA_REGISTERS / 2);

        fndsa_store_avx2(f, j,
                         fndsa_multiply_avx2(_mm256_add_epi16(t, b), unscale,
                                             _mm256_mullo_epi16(unscale, qinv)));
        fndsa_store_avx2(f, j + FNDSA_REGISTERS / 2,
                         fndsa_multiply_avx2(_mm256_sub_epi16(b, t), unscale_zeta,
                                             _mm256_mullo_epi16(unscale_zeta, qinv)));
    }
}

[[gnu::target("avx2")]]
static void fndsa_pointwise_avx2(struct fndsa_poly *f, const struct fndsa_poly *g)
{
    const __m256i qinv = _mm256_set1_epi16(FNDSA_QINV);

    for (size_t j = 0; j < FNDSA_REGISTERS; j++) {
        const __m256i b = fndsa_load_avx2(g, j);

        fndsa_store_avx2(f, j, fndsa_multiply_avx2(fndsa_load_avx2(f, j), b,
                                                   _mm256_mullo_epi16(b, qinv)));
    }
}

#endif

// The functions of a back end.
struct fndsa_backend {
    void (*ntt)(struct fndsa_poly *f);
    void (*ntt_inverse)(struct fndsa_poly *f);
    void (*pointwise)(struct fndsa_poly *f, const struct fndsa_poly *g);
};

static const struct fndsa_backend fndsa_portable = {
    .ntt = fndsa_ntt_portable,
    .ntt_inverse = fndsa_ntt_inverse_portable,
    .pointwise = fndsa_pointwise_portable,
};

#if defined(CPU_X86_64)

static const struct fndsa_backend fndsa_avx2 = {
    .ntt = fndsa_ntt_avx2,
    .ntt_inverse = fndsa_ntt_inverse_avx2,
    .pointwise = fndsa_pointwise_avx2,
};

#endif

static const struct fndsa_backend *fndsa_select(void)
{
#if defined(CPU_X86_64)
    if (cpu_features() & CPU_AVX2) {
        return &fndsa_avx2;
    }
#endif
    return &fndsa_portable;
}

// The polynomial of a public key (section 3.11.4), with coefficients
// nearest to zero, or false if the bytes are no key: the first is another
// than FNDSA_KEY_HEADER, or a coefficient is q or more.
static bool fndsa_decode_key(struct fndsa_poly *h, const uint8_t pk[static FNDSA_PUBLIC_KEY_BYTES])
{
    if (pk[0] != FNDSA_KEY_HEADER) {
        return false;
    }
    // Four coefficients are seven bytes, the first bit first.
    for (size_t i = 0; i < FNDSA_N; i += 4) {
        const uint8_t *const in = pk + 1 + i / 4 * 7;
        uint64_t bits = 0;

        for (size_t at = 0; at < 7; at++) {
            bits = bits << 8 | in[at];
        }
        for (size_t k = 0; k < 4; k++) {
            const int32_t value = (int32_t)(bits >> (FNDSA_H_BITS * (3 - k)) & 0x3fff);

            if (value >= FNDSA_Q) {
                return false;
            }
            h->c[i + k] = (int16_t)(value > FNDSA_Q / 2 ? value - FNDSA_Q : value);
        }
    }
    return true;
}

// The polynomial s2 of a signature (algorithm 18), or false if the bytes
// encode none. A coefficient is its sign, the low seven bits of its size,
// and as many zeros as its size holds 128, with a one after them.
static bool fndsa_decode_s2(struct fndsa_poly *s2, const uint8_t in[static FNDSA_S2_BYTES])
{
    size_t bit = 0;

    for (size_t i = 0; i < FNDSA_N; i++) {
        // A coefficient takes nine bits or more. The first eight lie in
        // two bytes, and the ninth is in the second of them or after it.
        if (bit + 9 > FNDSA_S2_BITS) {
            return false;
        }
        const unsigned two = (unsigned)in[bit / 8] << 8 | in[bit / 8 + 1];
        const unsigned first = two >> (8 - bit % 8) & 0xff;
        unsigned size = first & 127;

        bit += 8;
        for (;;) {
            if (bit == FNDSA_S2_BITS) {
                return false;
            }
            const unsigned one = in[bit / 8] >> (7 - bit % 8) & 1;

            bit++;
            if (one != 0) {
                break;
            }
            size += 128;
            if (size > FNDSA_LARGEST) {
                return false;
            }
        }
        // Zero has one sign.
        if (first >= 128 && size == 0) {
            return false;
        }
        s2->c[i] = (int16_t)(first >= 128 ? -(int)size : (int)size);
    }
    // What is left is zeros: of the byte that the last bit lies in, and of
    // the bytes after it.
    if (bit % 8 != 0 && (in[bit / 8] & 0xff >> bit % 8) != 0) {
        return false;
    }
    for (size_t at = (bit + 7) / 8; at < FNDSA_S2_BYTES; at++) {
        if (in[at] != 0) {
            return false;
        }
    }
    return true;
}

// The polynomial c that a nonce and a message hash to (algorithm 3), with
// coefficients in [0, q).
static void fndsa_hash(struct fndsa_poly *c, const uint8_t nonce[static FNDSA_NONCE_BYTES],
                       const uint8_t *msg, size_t msg_len)
{
    struct keccak sponge;
    uint8_t squeezed[FNDSA_SQUEEZED];
    size_t i = 0;

    shake256_init(&sponge);
    keccak_absorb(&sponge, nonce, FNDSA_NONCE_BYTES);
    keccak_absorb(&sponge, msg, msg_len);
    while (i < FNDSA_N) {
        keccak_squeeze(&sponge, squeezed, sizeof squeezed);
        for (size_t at = 0; at < sizeof squeezed && i < FNDSA_N; at += 2) {
            const int32_t t = squeezed[at] << 8 | squeezed[at + 1];

            if (t < FNDSA_HASHED_BELOW) {
                c->c[i++] = (int16_t)(t % FNDSA_Q);
            }
        }
    }
}

// Algorithm 16.
bool fndsa_verify(const uint8_t pk[static FNDSA_PUBLIC_KEY_BYTES], const uint8_t *msg,
                  size_t msg_len, const uint8_t sig[static FNDSA_SIGNATURE_BYTES])
{
    const struct fndsa_backend *const backend = fndsa_select();
    struct fndsa_poly h;
    struct fndsa_poly s2;
    struct fndsa_poly product;
    struct fndsa_poly c;
    uint64_t norm = 0;

    if (sig[0] != FNDSA_SIGNATURE_HEADER || !fndsa_decode_key(&h, pk) ||
        !fndsa_decode_s2(&s2, sig + FNDSA_S2_AT)) {
        return false;
    }
    // s2 h.
    product = s2;
    backend->ntt(&product);
    backend->ntt(&h);
    backend->pointwise(&product, &h);
    backend->ntt_inverse(&product);

    fndsa_hash(&c, sig + 1, msg, msg_len);
    for (size_t j = 0; j < FNDSA_N; j++) {
        // s1, nearest to zero: from -6144 to 6144.
        const int32_t residue = fndsa_canonical((int16_t)(c.c[j] - product.c[j]));
        const int32_t s1 = residue > FNDSA_Q / 2 ? residue - FNDSA_Q : residue;

        norm += (uint64_t)(s1 * s1) + (uint64_t)(s2.c[j] * s2.c[j]);
    }
    return norm <= FNDSA_BOUND;
}
