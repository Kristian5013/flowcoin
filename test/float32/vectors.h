// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

// Known answers for tests.c and parts.c, written by vectors.py from a model
// that follows the words of float32.h in whole numbers of any size and
// exact fractions. Do not edit; run the script again.

#ifndef TEST_FLOAT32_VECTORS_H
#define TEST_FLOAT32_VECTORS_H

#include <stddef.h>
#include <stdint.h>

// The numbers of the tables of float32.c, each worked out from what it
// stands for: the parts of a turn by which the 32 pairs of a head turn from
// one place to the next, the terms of the sine and of the cosine, the
// powers 2^-(i/256), the logarithm of e to the base two and the natural
// logarithm of two.

static const uint64_t float32_model_turns[] = {
    0x28be60db9391054a, 0x1e8dae29db02bb88, 0x16e96ecaebf83f44, 0x112e743e936615ee,
    0x0ce2601005b0277c, 0x09a96eb80f7efaf3, 0x073ed00d7f5d2561, 0x056ee9ce86c0d77b,
    0x041309af8ec1b3bb, 0x030e2b042f8045f4, 0x024a8b144acc0654, 0x01b7d86ca8570231,
    0x0149d66800919d8c, 0x00f757df34bfe5e5, 0x00b97b348cbc83bd, 0x008b176173e0158c,
    0x00684dc4c179c52c, 0x004e37806b266d65, 0x003aa782077acd6f, 0x002bfc0adda24d05,
    0x0020fbd73341c2f4, 0x0018bbfcb87996fd, 0x00128c520e12d9f9, 0x000de8bcf1fccef4,
    0x000a6e2d468c2d51, 0x0007d259a450a48a, 0x0005dd8d00bf7af1, 0x000466011629d480,
    0x00034c6251ecf9e5, 0x00027932df3f5be6, 0x0001dad5016848ff, 0x00016412e4ffae4c,
};

static const uint32_t float32_model_sine[] = {
    0xc90fdaa2, 0x14abbce6, 0x00a335e3, 0x000265a6, 0x00000542, 0x00000008,
};

static const uint32_t float32_model_cosine[] = {
    0x4ef4f327, 0x040f07c2, 0x00155d3c, 0x00003c3f, 0x0000006a,
};

static const uint32_t float32_model_powers[] = {
    0x80000000, 0x7fa765ad, 0x7f4f08ae, 0x7ef6e8da, 0x7e9f0606, 0x7e476009, 0x7deff6b6, 0x7d98c9e6,
    0x7d41d96e, 0x7ceb2523, 0x7c94acde, 0x7c3e7073, 0x7be86fba, 0x7b92aa88, 0x7b3d20b6, 0x7ae7d21a,
    0x7a92be8b, 0x7a3de5df, 0x79e947ef, 0x7994e492, 0x7940bb9e, 0x78ecccec, 0x78991854, 0x78459dac,
    0x77f25cce, 0x779f5590, 0x774c87cc, 0x76f9f359, 0x76a7980f, 0x765575c8, 0x76038c5b, 0x75b1dba2,
    0x75606374, 0x750f23ab, 0x74be1c20, 0x746d4cac, 0x741cb528, 0x73cc556d, 0x737c2d55, 0x732c3cba,
    0x72dc8374, 0x728d015d, 0x723db650, 0x71eea226, 0x719fc4b9, 0x71511de4, 0x7102ad80, 0x70b47368,
    0x70666f76, 0x7018a185, 0x6fcb096f, 0x6f7da710, 0x6f307a41, 0x6ee382de, 0x6e96c0c3, 0x6e4a33c9,
    0x6dfddbcc, 0x6db1b8a8, 0x6d65ca38, 0x6d1a1057, 0x6cce8ae1, 0x6c8339b2, 0x6c381ca6, 0x6bed3399,
    0x6ba27e65, 0x6b57fce9, 0x6b0daeff, 0x6ac39485, 0x6a79ad56, 0x6a2ff94f, 0x69e6784d, 0x699d2a2c,
    0x69540ec9, 0x690b2601, 0x68c26fb1, 0x6879ebb6, 0x683199ed, 0x67e97a34, 0x67a18c68, 0x6759d065,
    0x6712460b, 0x66caed35, 0x6683c5c3, 0x663ccf92, 0x65f60a7f, 0x65af766a, 0x6569132f, 0x6522e0ad,
    0x64dcdec3, 0x64970d4f, 0x64516c2e, 0x640bfb41, 0x63c6ba64, 0x6381a978, 0x633cc85b, 0x62f816eb,
    0x62b39509, 0x626f4292, 0x622b1f66, 0x61e72b65, 0x61a3666d, 0x615fd05e, 0x611c6919, 0x60d9307b,
    0x60962665, 0x60534ab7, 0x60109d51, 0x5fce1e12, 0x5f8bccdb, 0x5f49a98c, 0x5f07b405, 0x5ec5ec26,
    0x5e8451d0, 0x5e42e4e3, 0x5e01a53f, 0x5dc092c7, 0x5d7fad59, 0x5d3ef4d7, 0x5cfe6923, 0x5cbe0a1c,
    0x5c7dd7a4, 0x5c3dd19c, 0x5bfdf7e5, 0x5bbe4a61, 0x5b7ec8f2, 0x5b3f7377, 0x5b0049d4, 0x5ac14bea,
    0x5a82799a, 0x5a43d2c6, 0x5a055751, 0x59c7071c, 0x5988e209, 0x594ae7fb, 0x590d18d3, 0x58cf7474,
    0x5891fac1, 0x5854ab9b, 0x581786e6, 0x57da8c83, 0x579dbc57, 0x57611642, 0x57249a29, 0x56e847ef,
    0x56ac1f75, 0x567020a0, 0x56344b52, 0x55f89f70, 0x55bd1cdb, 0x5581c378, 0x55469329, 0x550b8bd4,
    0x54d0ad5a, 0x5495f7a1, 0x545b6a8b, 0x542105fd, 0x53e6c9da, 0x53acb607, 0x5372ca68, 0x533906e0,
    0x52ff6b55, 0x52c5f7aa, 0x528cabc3, 0x52538786, 0x521a8ad7, 0x51e1b59a, 0x51a907b4, 0x5170810b,
    0x51382182, 0x50ffe8fe, 0x50c7d765, 0x508fec9c, 0x50582888, 0x50208b0e, 0x4fe91413, 0x4fb1c37c,
    0x4f7a9930, 0x4f439514, 0x4f0cb70c, 0x4ed5ff00, 0x4e9f6cd4, 0x4e69006e, 0x4e32b9b4, 0x4dfc988c,
    0x4dc69cdd, 0x4d90c68b, 0x4d5b157e, 0x4d25899c, 0x4cf022ca, 0x4cbae0ef, 0x4c85c3f1, 0x4c50cbb8,
    0x4c1bf829, 0x4be7492b, 0x4bb2bea5, 0x4b7e587e, 0x4b4a169c, 0x4b15f8e6, 0x4ae1ff43, 0x4aae299b,
    0x4a7a77d4, 0x4a46e9d6, 0x4a137f88, 0x49e038d0, 0x49ad1598, 0x497a15c4, 0x4947393f, 0x49147fee,
    0x48e1e9ba, 0x48af768a, 0x487d2646, 0x484af8d6, 0x4818ee22, 0x47e70611, 0x47b5408c, 0x47839d7b,
    0x47521cc6, 0x4720be55, 0x46ef8210, 0x46be67e0, 0x468d6fae, 0x465c9961, 0x462be4e2, 0x45fb521a,
    0x45cae0f2, 0x459a9152, 0x456a6323, 0x453a564d, 0x450a6abb, 0x44daa054, 0x44aaf702, 0x447b6ead,
    0x444c0740, 0x441cc0a3, 0x43ed9ac0, 0x43be957f, 0x438fb0cb, 0x4360ec8d, 0x433248ae, 0x4303c518,
    0x42d561b4, 0x42a71e6c, 0x4278fb2b, 0x424af7da, 0x421d1462, 0x41ef50ae, 0x41c1aca7, 0x41942839,
    0x4166c34c, 0x41397dcc, 0x410c57a2, 0x40df50b8, 0x40b268fa, 0x4085a051, 0x4058f6a8, 0x402c6be9,
};

static const uint64_t float32_model_log2_e = 0xb8aa3b29;
static const uint64_t float32_model_ln_2 = 0xb17217f8;

// The cosine and the sine of angles that are given as parts of a turn in
// units of 2^-64: magnitudes in units of 2^-32, and whether each is below
// zero.
struct float32_model_angle {
    uint64_t phase;
    uint64_t cosine;
    uint64_t sine;
    bool cosine_negative;
    bool sine_negative;
};

static const struct float32_model_angle float32_model_angles[] = {
    {0x0000000000000000, 0x100000000, 0x000000000, false, false},
    {0x2000000000000000, 0x0b504f333, 0x0b504f334, false, false},
    {0x4000000000000000, 0x000000000, 0x100000000, true, false},
    {0x6000000000000000, 0x0b504f334, 0x0b504f333, true, false},
    {0x8000000000000000, 0x100000000, 0x000000000, true, true},
    {0xa000000000000000, 0x0b504f333, 0x0b504f334, true, true},
    {0xc000000000000000, 0x000000000, 0x100000000, false, true},
    {0xe000000000000000, 0x0b504f334, 0x0b504f333, false, true},
    {0xffffffffffffffff, 0x100000000, 0x000000006, false, true},
    {0x1fffffffffffffff, 0x0b504f339, 0x0b504f32f, false, false},
    {0x3fffffffffffffff, 0x000000006, 0x100000000, false, false},
    {0x5fffffffffffffff, 0x0b504f32f, 0x0b504f339, true, false},
    {0x7fffffffffffffff, 0x100000000, 0x000000006, true, false},
    {0x9fffffffffffffff, 0x0b504f339, 0x0b504f32f, true, true},
    {0xbfffffffffffffff, 0x000000006, 0x100000000, true, true},
    {0xdfffffffffffffff, 0x0b504f32f, 0x0b504f339, false, true},
    {0x0000000100000000, 0x100000000, 0x000000006, false, false},
    {0x2000000100000000, 0x0b504f32f, 0x0b504f339, false, false},
    {0x4000000100000000, 0x000000006, 0x100000000, true, false},
    {0x6000000100000000, 0x0b504f339, 0x0b504f32f, true, false},
    {0x8000000100000000, 0x100000000, 0x000000006, true, true},
    {0xa000000100000000, 0x0b504f32f, 0x0b504f339, true, true},
    {0xc000000100000000, 0x000000006, 0x100000000, false, true},
    {0xe000000100000000, 0x0b504f339, 0x0b504f32f, false, true},
    {0x9e3779b97f4a7c15, 0x0bcc434f4, 0x0acecee8f, true, true},
    {0x3c6ef372fe94f82a, 0x01661884a, 0x0ff0510ba, false, false},
    {0xdaa66d2c7ddf743f, 0x09bc2a62f, 0x0cb296b3b, false, true},
    {0x78dde6e5fd29f054, 0x0fc162ed7, 0x02c97303a, true, false},
    {0x1715609f7c746c69, 0x0d80058d7, 0x089670276, false, false},
    {0xb54cda58fbbee87e, 0x042756d85, 0x0f7391a65, true, true},
    {0x538454127b096493, 0x075fe00b2, 0x0e32fd1fe, true, false},
    {0xf1bbcdcbfa53e0a8, 0x0f0775c47, 0x057d1613a, false, true},
    {0x8ff34785799e5cbd, 0x0eca1e90f, 0x061adae45, true, true},
    {0x2e2ac13ef8e8d8d2, 0x06c812bd4, 0x0e7de3385, false, false},
    {0xcc623af8783354e7, 0x04c9dde07, 0x0f444198d, false, true},
    {0x6a99b4b1f77dd0fc, 0x0dd7e7b57, 0x0805c3f50, true, false},
    {0x08d12e6b76c84d11, 0x0fa076c6c, 0x036f7da3a, false, false},
    {0xa708a824f612c926, 0x0933baeae, 0x0d16c8a15, true, true},
    {0x454021de755d453b, 0x020e61397, 0x0fde09568, true, false},
    {0xe3779b97f4a7c150, 0x0c3c00959, 0x0a4fa7a40, false, true},
    {0x81af155173f23d65, 0x0ffc8092b, 0x00a93ce15, true, true},
    {0x1fe68f0af33cb97a, 0x0b575d836, 0x0b493c79d, false, false},
    {0xbe1e08c47287358f, 0x00bd333e0, 0x0ffba0c18, true, true},
    {0x5c55827df1d1b1a4, 0x0a40583b3, 0x0c48d78cb, true, false},
    {0xfa8cfc37711c2db9, 0x0fdb6b99c, 0x02223073a, false, true},
    {0x98c475f0f066a9ce, 0x0d223c5a4, 0x09235b267, true, true},
    {0x36fbefaa6fb125e3, 0x0382fee59, 0x0f9c203f7, false, false},
    {0xd5336963eefba1f8, 0x07f473ee9, 0x0de1e1bcd, false, true},
};

// e to the power of minus a number that is given in units of 2^-26, in
// units of 2^-32.
struct float32_model_power {
    uint64_t below;
    uint64_t power;
};

static const struct float32_model_power float32_model_powers_of[] = {
    {0x0000000000000000, 0x100000000},
    {0x0000000000000001, 0x0ffffffc1},
    {0x0000000000000002, 0x0ffffff81},
    {0x0000000000000003, 0x0ffffff41},
    {0x0000000000020000, 0x0ff802000},
    {0x000000000001ffff, 0x0ff802040},
    {0x0000000003ffffff, 0x05e2d58f0},
    {0x0000000004000000, 0x05e2d58d9},
    {0x0000000004000001, 0x05e2d58c1},
    {0x00000000ffffffff, 0x000000000},
    {0x0000000100000000, 0x000000000},
    {0x0000000100000001, 0x000000000},
    {0x8000000000000000, 0x000000000},
    {0x0000000084000000, 0x000000000},
    {0x0000000083ffffff, 0x000000000},
    {0x000000007f4a7c15, 0x000000000},
    {0x00000000fe94f82a, 0x000000000},
    {0x000000007ddf743f, 0x000000000},
    {0x00000000fd29f054, 0x000000000},
    {0x000000007c746c69, 0x000000000},
    {0x00000000fbbee87e, 0x000000000},
    {0x000000007b096493, 0x000000000},
    {0x00000000fa53e0a8, 0x000000000},
    {0x00000000799e5cbd, 0x000000000},
    {0x00000000f8e8d8d2, 0x000000000},
    {0x00000000783354e7, 0x000000000},
    {0x00000000f77dd0fc, 0x000000000},
    {0x0000000076c84d11, 0x000000000},
    {0x00000000f612c926, 0x000000000},
    {0x00000000755d453b, 0x000000000},
    {0x00000000f4a7c150, 0x000000000},
    {0x0000000073f23d65, 0x000000000},
    {0x00000000f33cb97a, 0x000000000},
    {0x000000007287358f, 0x000000000},
    {0x00000000f1d1b1a4, 0x000000000},
    {0x00000000711c2db9, 0x000000000},
    {0x00000000f066a9ce, 0x000000000},
    {0x000000006fb125e3, 0x000000000},
    {0x00000000eefba1f8, 0x000000000},
    {0x000000006e461e0d, 0x000000000},
    {0x0000000006b9c78b, 0x02fa4cf13},
    {0x0000000006b9c94d, 0x02fa4ba23},
    {0x0000000014e21790, 0x001621803},
    {0x000000002419585a, 0x00007e3da},
    {0x000000003570592a, 0x000001a76},
};

// The cosines and sines of the 65536 angles 0x9e3779b97f4a7c15 * i modulo
// 2^64, for i from 0: the SHAKE256 of 32 bytes of the two magnitudes as
// eight bytes each, the lowest first, and a byte that is 1 for a cosine
// below zero plus 2 for a sine below zero.
static const char float32_model_swept_angles[] =
    "61ff6f8d15dfcc3e6eca6bc51e5cb1082d27b9fc55cc6a0fd24cef1360217616";

// The powers of the 65536 numbers that are the lowest 32 bits of
// 0xc2b2ae3d27d4eb4f * i, shifted down by i % 12 bits: hashed as eight
// bytes each.
static const char float32_model_swept_powers[] =
    "015e644df2ebe18e796504347bb2f3f470ca7f51d2dd0cec1f589dad4e183da2";

// Pairs of floats, by their bits, and their sum: about zeros, floats that
// count as zero, floats that are not finite, sums beyond the largest float
// and below the smallest, and sums on the middle between two floats.
struct float32_summed {
    uint32_t a;
    uint32_t b;
    uint32_t sum;
};

static const struct float32_summed float32_summed[] = {
    {0x00000000, 0x00000000, 0x00000000},
    {0x80000000, 0x80000000, 0x00000000},
    {0x80000000, 0x00000000, 0x00000000},
    {0x3f800000, 0x00000000, 0x3f800000},
    {0x00000000, 0xbf800000, 0xbf800000},
    {0x3f800000, 0xbf800000, 0x00000000},
    {0x00000001, 0x3f800000, 0x3f800000},
    {0x007fffff, 0x807fffff, 0x00000000},
    {0x007fffff, 0x00800000, 0x00800000},
    {0x7f800000, 0x3f800000, 0x7f7fffff},
    {0xff800000, 0x3f800000, 0xff7fffff},
    {0x7f800000, 0xff800000, 0x00000000},
    {0x7fc00000, 0x7fc00000, 0x7f7fffff},
    {0xffc00000, 0x7fffffff, 0x00000000},
    {0x7f7fffff, 0x7f7fffff, 0x7f7fffff},
    {0xff7fffff, 0xff7fffff, 0xff7fffff},
    {0x7f7fffff, 0x73000000, 0x7f7fffff},
    {0x7f7fffff, 0x73000001, 0x7f7fffff},
    {0x00800001, 0x80800000, 0x00000000},
    {0x00800000, 0x00800000, 0x01000000},
    {0x00ffffff, 0x80800000, 0x00000000},
    {0x4b800000, 0x3f800000, 0x4b800000},
    {0x4b800001, 0x3f800000, 0x4b800002},
    {0x4b800000, 0x40400000, 0x4b800002},
};

// Floats and their squares, of the same kinds.
struct float32_squared {
    uint32_t value;
    uint32_t square;
};

static const struct float32_squared float32_squared[] = {
    {0x00000000, 0x00000000},
    {0x80000000, 0x00000000},
    {0x3f800000, 0x3f800000},
    {0xbf800000, 0x00000000},
    {0x00000001, 0x00000000},
    {0x007fffff, 0x00000000},
    {0x7f800000, 0x7f7fffff},
    {0xff800000, 0x00000000},
    {0x7fc00000, 0x7f7fffff},
    {0x7f7fffff, 0x7f7fffff},
    {0x00800000, 0x00000000},
    {0x1fffffff, 0x00000000},
    {0x20000000, 0x00800000},
    {0x5f7fffff, 0x7f7ffffe},
    {0x5f800000, 0x7f7fffff},
    {0x3fb504f3, 0x3fffffff},
    {0x3fb504f4, 0x40000001},
};

// Sums of floats whose exponents are apart by every number from 0 to
// 27. The fields of the lower exponents are 1, 100 and 227, the
// mantissas without their highest bit are 0x000000, 0x7fffff, 0x000001,
// 0x400000, 0x7ffffe and 0x2aaaaa, and the signs are all four pairs: in
// that order of the loops, with the sign of the float of the higher
// exponent in the lowest bit of the pair, the sums a + b and b + a of each,
// as four bytes each, the lowest first. This is their SHAKE256 of 32 bytes.
static const char float32_swept_sums[] =
    "6054a836daf1a697af33e1a3e51d3c276e481362495268f1dc7441c3db68648f";

// The squares of the floats of every exponent field from 1 to 254 with
// each of these mantissas, above zero and below it, hashed likewise.
static const char float32_swept_squares[] =
    "98ddfbf2b039edd808069286d97e23a5a1026d069fe3a23638bbbbcc849ade6d";

// Floats that the test draws from SHAKE256 over "FlowCoin float32 test
// floats" and the byte `number`: five bytes for each float. The first four
// are a word r, the lowest byte first, which gives the sign, the mantissa
// and the exponent field low + (r >> 23 & 255) % span; the float is a zero
// of its sign where the fifth byte is below `zeros`. All digests below are
// the SHAKE256 of 32 bytes of floats as four bytes each, the lowest first.
//
// Twice `count` floats: the sums of the first half with the second, and the
// squares of the first half.
struct float32_drawn {
    uint8_t number;
    size_t count;
    unsigned low;
    unsigned span;
    unsigned zeros;
    const char *sums;
    const char *squares;
};

static const struct float32_drawn float32_drawn[] = {
    {1, 4096, 100, 50, 16,
     "7e094e6066347c90840b7286ae4027d8831acb111a4a3397176b2828157712c8",
     "ae4c0cc04dfa215f4679e0601e5eb465f9b8e715d31c8082ce1534c585794adf"},
    {2, 4096, 1, 254, 8,
     "49c198649d4ab1096510a76228db4cab428248d59224dc9b76aaae40e3f0d7db",
     "49353a3d4520d74c16843c4202c365d0e4b580f6bd3693b12fdffdaa453a20ee"},
    {3, 4096, 125, 4, 0,
     "ae205589426fbafcc397d46c4323f2c635c593a98834da51418c6d5b6c391ef4",
     "1db98c2d0c1980b5e75fa8f5e741e32742aabe6fbe67f7ffea952148c2cf8ece"},
    {4, 4096, 0, 256, 0,
     "6a9ba3f935ae47dda04881cb061bd3b1614d2f678d20a743298f86e1f0ba5c84",
     "ca5bab200df0a3f6aeca691752e76335a23e7c41088fa687f8d39721005753f6"},
};

// Vectors for float32_norm(): what they become, and their scales.
struct float32_normed {
    uint8_t number;
    size_t rows;
    size_t length;
    unsigned low;
    unsigned span;
    unsigned zeros;
    const char *normed;
    const char *scales;
};

static const struct float32_normed float32_normed[] = {
    {11, 3, 64, 124, 4, 0,
     "144424e14ad15ecb7e02241910be24e5d46f234669ea4d10c815ac68edce58c4",
     "5ff4eb01f4540c2263ad7c8f2c92e22fe7e45a5b4403f99148efc11260d97e62"},
    {12, 2, 128, 100, 40, 26,
     "6662aa7296c41c9d033168f15e4b5d07e457faa2b795088c75b732062a0276a5",
     "e73d2a543701225085d4bce57b315366ece5be25e9c668ba4b916036636a67ab"},
    {13, 1, 4096, 120, 8, 5,
     "a2c4354e98d6f0d888af30f41b96667b7c16a1b782516a4637df0a8bc9043fda",
     "bac208b58fa677ce28423a550cbd28144d25927718ebcb475147b9f89ccbf2e6"},
    {14, 4, 64, 1, 254, 0,
     "594dc54ec60cd81caa792ddb478ad4a63b9a56dddf9f9a48a5b1663d952df62e",
     "3ae2239832e98da318cff5c26303d2972e5ba4827ddcfa13d90822382ddd71e4"},
    {15, 2, 192, 127, 1, 128,
     "7425c2080964ee7ee14ce1445cd86e14315b4018a396b053eb71c6620a838e9e",
     "6f69f7b644e0c1021a83876ad016f660685548d7a146bf4c9ea83265d7c67360"},
    {16, 1, 65536, 110, 30, 0,
     "86ee6d3ea0d5046db6692e5f5028ca5760a19914155bc22abe0440fd4a641c78",
     "9c2f3bfd50a0ab4b5eadf37e52702958620e1a6f722c40aa4a29f877fcda8ef3"},
    {17, 5, 1, 120, 10, 0,
     "a931fb27d65a3e5f370c600d8c93b640602e92abff0b4c241044f30caccf669e",
     "40505aaabef5108e5cadeec1d8842e4aab4d8d02ed3ef4e03c006550ee8fa9ea"},
    {18, 3, 7, 100, 30, 60,
     "fb07ec0be15227ce80c463afb722ea5016e3981d34d7535902833b1c64f960d0",
     "72021a4c6766d95bc5c4a34545a4d5715345ec948310e60daa242510123ab5b1"},
    {19, 2, 64, 120, 4, 256,
     "3351dd8fcaa76dfd641c75171d72c75476eaffaba68a990b2fb00bfda7a6527a",
     "119141dce89807096095d9729b0da80481a492498e235346efc58aa73335a351"},
    {20, 2, 1000, 0, 256, 0,
     "75ce982f471baac5d2cf7fa576c328f27766a7d2dfb80c60cf4b4752ba51c0cf",
     "9f4fab7d0c2bde2bdce818d63fccedc9fbbf81e5083742aede024bd2c06abf3d"},
};

// Vectors for float32_turn(), with the place of the first, the period of
// the places and whether the turn goes back.
struct float32_turned {
    uint8_t number;
    size_t rows;
    size_t length;
    uint64_t first;
    size_t period;
    bool back;
    unsigned low;
    unsigned span;
    unsigned zeros;
    const char *turned;
};

static const struct float32_turned float32_turned[] = {
    {31, 4, 64, UINT64_C(0), 4, false, 120, 10, 0,
     "cce9b408cfffbd6913b65cf7d3159156cae2a0d369162f999652b7e7d2eb384e"},
    {32, 8, 128, UINT64_C(0), 3, false, 120, 10, 10,
     "ed50ee0e0a3dfe75c35f2bc07bec62cded41283503d348d5c4bd19c83eeae532"},
    {33, 2, 192, UINT64_C(1000), 2, true, 110, 30, 0,
     "6653a6657ea4967158f3d44b6a9b7705c3abb859aa299c485268a6885eb4878a"},
    {34, 3, 64, UINT64_C(1099511640121), 5, false, 1, 254, 20,
     "151f1c1c7cb3fa4d82f177811463a3e83ed68f22d90f70b08afe49327032b167"},
    {35, 3, 64, UINT64_C(18446744073709551614), 7, true, 120, 10, 0,
     "0abf1884314d057d746da567acea3520cb700d66e72d5f764711dd40112feafa"},
    {36, 64, 64, UINT64_C(0), 64, false, 124, 6, 0,
     "ac5e851bb45fdb72f63de42ec1384bd46ecd2540b8d8dc387a821f17f3776fdb"},
    {37, 2, 64, UINT64_C(77), 1, false, 0, 256, 0,
     "343010eb6e8b5f74abe9c3b8e61b19aeb9521c0072ffc83d8dc25ce79664f1fb"},
};

// Scores for float32_softmax(), with the power of two that they are taken
// times and whether a row has its first scores alone.
struct float32_shared {
    uint8_t number;
    size_t rows;
    size_t length;
    int power;
    bool causal;
    unsigned low;
    unsigned span;
    unsigned zeros;
    const char *shares;
};

static const struct float32_shared float32_shared[] = {
    {51, 64, 64, -3, true, 125, 6, 0,
     "1ff1ce272c5fd3fe52b491d0da5ca3ecb53b444e6e99c095ab77e7e2da873d64"},
    {52, 4, 256, 0, false, 120, 10, 0,
     "38b58d9bc63ee457550fe5fab5c085aa7dcbd404f518ad76c2fb249641d9ba89"},
    {53, 128, 64, -3, true, 100, 50, 20,
     "56728ccef60584e86bf321c5e200bae9211e0b90f969755c381ef07c8c40eb32"},
    {54, 3, 1000, 0, false, 127, 4, 0,
     "5f6d875ecb0b4cb6106859df62512bc704857ecead6bbe4541318d14575ce19e"},
    {55, 2, 64, 30, false, 130, 20, 0,
     "f7d246d78120b5d7b11fc14575790be2bc2300659606da9d16b50417096f7a24"},
    {56, 2, 64, -64, false, 100, 80, 0,
     "955ad4b64b0a87960b94cfef4e756d3b84b2b4af2417fca59ce87b6ef2e126ed"},
    {57, 4, 1, 0, true, 120, 10, 0,
     "27a66e2926d93e79670d051e7986b7a124fc53fbb293667160b18e627c81356a"},
    {58, 2, 64, 0, false, 0, 256, 0,
     "a5c40636256f512b053656576558c960d424c4a1139197dde5e52ebd9c096f9b"},
    {59, 2, 64, 64, true, 60, 10, 0,
     "c9435de0c6eef968189ddfba3ac3b59183013fe8c1ee53251783e9b838c3f903"},
};

// Vectors of `length` floats that are all `value`, for float32_norm():
// what each of them becomes, and the scale.
struct float32_same {
    uint32_t value;
    size_t length;
    uint32_t normed;
    uint32_t scale;
};

static const struct float32_same float32_same[] = {
    {0x7f7fffff, 65536, 0x3f800000, 0x00000000},
    {0x00800000, 65536, 0x3f800000, 0x7e800000},
    {0x7f7fffff, 1, 0x3f800000, 0x00000000},
    {0x00800000, 1, 0x3f800000, 0x7e800000},
    {0x3f800000, 3, 0x3f800000, 0x3f800000},
    {0xc0200000, 1000, 0xbf800000, 0x3ecccccd},
    {0x7fc00000, 7, 0x3f800000, 0x00000000},
    {0x00000001, 5, 0x00000000, 0x00000000},
    {0x3f800001, 65535, 0x3f800000, 0x3f7ffffe},
    {0xff800000, 2, 0xbf800000, 0x00000000},
    {0x7f000000, 4, 0x3f800000, 0x00000000},
    {0x01000000, 4096, 0x3f800000, 0x7e000000},
    {0x3eaaaaab, 3, 0x3f800000, 0x40400000},
};

// Vectors of `length` floats that are drawn like the others, without
// zeros, and then have `one` for their first float: what float32_norm()
// makes of them, and the scale.
struct float32_among {
    uint8_t number;
    size_t length;
    uint32_t one;
    unsigned low;
    unsigned span;
    const char *normed;
    uint32_t scale;
};

static const struct float32_among float32_among[] = {
    {81, 65536, 0x3f800000, 104, 1,
     "3f245f3afaa0cdce45843efec8967a60a47573ae4876d9aaace3d1bb066e3a93", 0x43800000},
    {82, 65536, 0x3f800000, 97, 4,
     "8934e4ddf1ae495d9999f4152681baee477e774f4d2be762826212117291f175", 0x43800000},
    {83, 4096, 0x3f800000, 103, 2,
     "fc1dfeb92bc750d6f114d6b51ddc1ca59d4f47e9f9821390d1198d56f62f9ad1", 0x42800000},
    {84, 65536, 0x3fb504f3, 104, 1,
     "f5a8aee260fcac5182c2223444c70c1349a225285d1e3720d2b14d401d8671bc", 0x433504f3},
    {85, 65536, 0x7f7fffff, 229, 4,
     "dfb40d51fe0f9f8ce1dfec897d14160aa5a298e797c23fd1e8ecb42e1e6eb21f", 0x03800000},
    {86, 65536, 0x3fb504f3, 97, 4,
     "239a8fe559234fedeeb5f2a21900b2a1f50dee1f9e3f67274831281a0167ae84", 0x433504f3},
    {88, 65536, 0x3fffffff, 90, 8,
     "253d622750b1bc83456844e06fb1acb9042f2d53efce9d205b4d4d103752d967", 0x43000000},
};

// Vectors of `length` floats for float32_norm(), the first of them `one`
// and every other `others`: what the two become, and the scale.
struct float32_mixed {
    uint32_t one;
    uint32_t others;
    size_t length;
    uint32_t normed;
    uint32_t normed_others;
    uint32_t scale;
};

static const struct float32_mixed float32_mixed[] = {
    {0x3f800000, 0xbfffffff, 2, 0x3f21e89c, 0xbfa1e89b, 0x3f21e89c},
    {0x3f800000, 0xbf800000, 2, 0x3f800000, 0xbf800000, 0x3f800000},
    {0x3f800000, 0xbfb5a7c3, 2, 0x3f5088cf, 0xbf93f962, 0x3f5088cf},
    {0x3f800000, 0xbf7fffff, 2, 0x3f800000, 0xbf7fffff, 0x3f800000},
    {0x3f800000, 0xbf000000, 2, 0x3fa1e89b, 0xbf21e89b, 0x3fa1e89b},
    {0x3f800000, 0xbf35a7c3, 2, 0x3f93a0ea, 0xbf518308, 0x3f93a0ea},
    {0x3f800000, 0xbdffffff, 2, 0x3fb39f19, 0xbe339f19, 0x3fb39f19},
    {0x3f800000, 0xbd800000, 2, 0x3fb4aab4, 0xbdb4aab4, 0x3fb4aab4},
    {0x3f800000, 0xbdb5a7c3, 2, 0x3fb44fba, 0xbdffe50f, 0x3fb44fba},
    {0x3f800000, 0xbc7fffff, 2, 0x3fb4ff4b, 0xbcb4ff4b, 0x3fb4ff4b},
    {0x3f800000, 0xbc000000, 2, 0x3fb50389, 0xbc350389, 0x3fb50389},
    {0x3f800000, 0xbc35a7c3, 2, 0x3fb5021a, 0xbc80711b, 0x3fb5021a},
    {0x3f800000, 0xbbffffff, 2, 0x3fb50389, 0xbc350388, 0x3fb50389},
    {0x3f800000, 0xbb800000, 2, 0x3fb50499, 0xbbb50499, 0x3fb50499},
    {0x3f800000, 0xbbb5a7c3, 2, 0x3fb5043d, 0xbc00729f, 0x3fb5043d},
    {0x3f800000, 0xbb7fffff, 2, 0x3fb50499, 0xbbb50498, 0x3fb50499},
    {0x3f800000, 0xbb000000, 2, 0x3fb504dd, 0xbb3504dd, 0x3fb504dd},
    {0x3f800000, 0xbb35a7c3, 2, 0x3fb504c6, 0xbb807300, 0x3fb504c6},
    {0x3f800000, 0xb9ffffff, 2, 0x3fb504f2, 0xba3504f1, 0x3fb504f2},
    {0x3f800000, 0xb9800000, 2, 0x3fb504f3, 0xb9b504f3, 0x3fb504f3},
    {0x3f800000, 0xb9b5a7c3, 2, 0x3fb504f2, 0xba007320, 0x3fb504f2},
    {0x3f800000, 0xb4ffffff, 2, 0x3fb504f3, 0xb53504f2, 0x3fb504f3},
    {0x3f800000, 0xb4800000, 2, 0x3fb504f3, 0xb4b504f3, 0x3fb504f3},
    {0x3f800000, 0xb4b5a7c3, 2, 0x3fb504f3, 0xb5007320, 0x3fb504f3},
    {0x3f800000, 0xb47fffff, 2, 0x3fb504f3, 0xb4b504f2, 0x3fb504f3},
    {0x3f800000, 0xb4000000, 2, 0x3fb504f3, 0xb43504f3, 0x3fb504f3},
    {0x3f800000, 0xb435a7c3, 2, 0x3fb504f3, 0xb4807320, 0x3fb504f3},
    {0x3f800000, 0xb3ffffff, 2, 0x3fb504f3, 0xb43504f2, 0x3fb504f3},
    {0x3f800000, 0xb3800000, 2, 0x3fb504f3, 0xb3b504f3, 0x3fb504f3},
    {0x3f800000, 0xb3b5a7c3, 2, 0x3fb504f3, 0xb4007320, 0x3fb504f3},
    {0x3f800000, 0xb37fffff, 2, 0x3fb504f3, 0xb3b504f2, 0x3fb504f3},
    {0x3f800000, 0xb3000000, 2, 0x3fb504f3, 0xb33504f3, 0x3fb504f3},
    {0x3f800000, 0xb335a7c3, 2, 0x3fb504f3, 0xb3807320, 0x3fb504f3},
    {0x3f800000, 0xabffffff, 2, 0x3fb504f3, 0xac3504f2, 0x3fb504f3},
    {0x3f800000, 0xab800000, 2, 0x3fb504f3, 0xabb504f3, 0x3fb504f3},
    {0x3f800000, 0xabb5a7c3, 2, 0x3fb504f3, 0xac007320, 0x3fb504f3},
    {0x3f800000, 0xbfffffff, 64, 0x3f00c1b5, 0xbf80c1b4, 0x3f00c1b5},
    {0x3f800000, 0xbf800000, 64, 0x3f800000, 0xbf800000, 0x3f800000},
    {0x3f800000, 0xbfb5a7c3, 64, 0x3f35196f, 0xbf8081a9, 0x3f35196f},
    {0x3f800000, 0xbf7fffff, 64, 0x3f800000, 0xbf800000, 0x3f800000},
    {0x3f800000, 0xbf000000, 64, 0x3ffa33f9, 0xbf7a33f9, 0x3ffa33f9},
    {0x3f800000, 0xbf35a7c3, 64, 0x3fb3030a, 0xbf7e0ceb, 0x3fb3030a},
    {0x3f800000, 0xbdffffff, 64, 0x40b5bb0a, 0xbf35bb09, 0x40b5bb0a},
    {0x3f800000, 0xbd800000, 64, 0x40e554fc, 0xbee554fc, 0x40e554fc},
    {0x3f800000, 0xbdb5a7c3, 64, 0x40d153a4, 0xbf148950, 0x40d153a4},
    {0x3f800000, 0xbc7fffff, 64, 0x40fe0dbe, 0xbdfe0dbd, 0x40fe0dbe},
    {0x3f800000, 0xbc000000, 64, 0x40ff825d, 0xbd7f825d, 0x40ff825d},
    {0x3f800000, 0xbc35a7c3, 64, 0x40ff03b1, 0xbdb4f4ba, 0x40ff03b1},
    {0x3f800000, 0xbbffffff, 64, 0x40ff825d, 0xbd7f825c, 0x40ff825d},
    {0x3f800000, 0xbb800000, 64, 0x40ffe086, 0xbcffe086, 0x40ffe086},
    {0x3f800000, 0xbbb5a7c3, 64, 0x40ffc0a6, 0xbd357acf, 0x40ffc0a6},
    {0x3f800000, 0xbb7fffff, 64, 0x40ffe086, 0xbcffe085, 0x40ffe086},
    {0x3f800000, 0xbb000000, 64, 0x40fff820, 0xbc7ff820, 0x40fff820},
    {0x3f800000, 0xbb35a7c3, 64, 0x40fff025, 0xbcb59c83, 0x40fff025},
    {0x3f800000, 0xb9ffffff, 64, 0x40ffff82, 0xbb7fff81, 0x40ffff82},
    {0x3f800000, 0xb9800000, 64, 0x40ffffe0, 0xbaffffe0, 0x40ffffe0},
    {0x3f800000, 0xb9b5a7c3, 64, 0x40ffffc1, 0xbb35a796, 0x40ffffc1},
    {0x3f800000, 0xb4ffffff, 64, 0x41000000, 0xb67fffff, 0x41000000},
    {0x3f800000, 0xb4800000, 64, 0x41000000, 0xb6000000, 0x41000000},
    {0x3f800000, 0xb4b5a7c3, 64, 0x41000000, 0xb635a7c3, 0x41000000},
    {0x3f800000, 0xb47fffff, 64, 0x41000000, 0xb5ffffff, 0x41000000},
    {0x3f800000, 0xb4000000, 64, 0x41000000, 0xb5800000, 0x41000000},
    {0x3f800000, 0xb435a7c3, 64, 0x41000000, 0xb5b5a7c3, 0x41000000},
    {0x3f800000, 0xb3ffffff, 64, 0x41000000, 0xb57fffff, 0x41000000},
    {0x3f800000, 0xb3800000, 64, 0x41000000, 0xb5000000, 0x41000000},
    {0x3f800000, 0xb3b5a7c3, 64, 0x41000000, 0xb535a7c3, 0x41000000},
    {0x3f800000, 0xb37fffff, 64, 0x41000000, 0xb4ffffff, 0x41000000},
    {0x3f800000, 0xb3000000, 64, 0x41000000, 0xb4800000, 0x41000000},
    {0x3f800000, 0xb335a7c3, 64, 0x41000000, 0xb4b5a7c3, 0x41000000},
    {0x3f800000, 0xabffffff, 64, 0x41000000, 0xad7fffff, 0x41000000},
    {0x3f800000, 0xab800000, 64, 0x41000000, 0xad000000, 0x41000000},
    {0x3f800000, 0xabb5a7c3, 64, 0x41000000, 0xad35a7c3, 0x41000000},
    {0x3f800000, 0xbfffffff, 4096, 0x3f000301, 0xbf800300, 0x3f000301},
    {0x3f800000, 0xbf800000, 4096, 0x3f800000, 0xbf800000, 0x3f800000},
    {0x3f800000, 0xbfb5a7c3, 4096, 0x3f34658c, 0xbf800204, 0x3f34658c},
    {0x3f800000, 0xbf7fffff, 4096, 0x3f800000, 0xbf800000, 0x3f800000},
    {0x3f800000, 0xbf000000, 4096, 0x3fffe803, 0xbf7fe803, 0x3fffe803},
    {0x3f800000, 0xbf35a7c3, 4096, 0x3fb45d27, 0xbf7ff81d, 0x3fb45d27},
    {0x3f800000, 0xbdffffff, 4096, 0x40fe0dbf, 0xbf7e0dbe, 0x40fe0dbf},
    {0x3f800000, 0xbd800000, 4096, 0x41786291, 0xbf786291, 0x41786291},
    {0x3f800000, 0xbdb5a7c3, 4096, 0x4131abda, 0xbf7c25df, 0x4131abda},
    {0x3f800000, 0xbc7fffff, 4096, 0x423507c8, 0xbf3507c7, 0x423507c8},
    {0x3f800000, 0xbc000000, 4096, 0x4264fa9d, 0xbee4fa9d, 0x4264fa9d},
    {0x3f800000, 0xbc35a7c3, 4096, 0x4250c970, 0xbf14273f, 0x4250c970},
    {0x3f800000, 0xbbffffff, 4096, 0x4264fa9d, 0xbee4fa9c, 0x4264fa9d},
    {0x3f800000, 0xbb800000, 4096, 0x42785bb7, 0xbe785bb7, 0x42785bb7},
    {0x3f800000, 0xbbb5a7c3, 4096, 0x427144a1, 0xbeab33a1, 0x427144a1},
    {0x3f800000, 0xbb7fffff, 4096, 0x42785bb7, 0xbe785bb6, 0x42785bb7},
    {0x3f800000, 0xbb000000, 4096, 0x427e060c, 0xbdfe060c, 0x427e060c},
    {0x3f800000, 0xbb35a7c3, 4096, 0x427c10c0, 0xbe32dd07, 0x427c10c0},
    {0x3f800000, 0xb9ffffff, 4096, 0x427fe008, 0xbcffe007, 0x427fe008},
    {0x3f800000, 0xb9800000, 4096, 0x427ff801, 0xbc7ff801, 0x427ff801},
    {0x3f800000, 0xb9b5a7c3, 4096, 0x427fefe6, 0xbcb59c56, 0x427fefe6},
    {0x3f800000, 0xb4ffffff, 4096, 0x42800000, 0xb7ffffff, 0x42800000},
    {0x3f800000, 0xb4800000, 4096, 0x42800000, 0xb7800000, 0x42800000},
    {0x3f800000, 0xb4b5a7c3, 4096, 0x42800000, 0xb7b5a7c3, 0x42800000},
    {0x3f800000, 0xb47fffff, 4096, 0x42800000, 0xb77fffff, 0x42800000},
    {0x3f800000, 0xb4000000, 4096, 0x42800000, 0xb7000000, 0x42800000},
    {0x3f800000, 0xb435a7c3, 4096, 0x42800000, 0xb735a7c3, 0x42800000},
    {0x3f800000, 0xb3ffffff, 4096, 0x42800000, 0xb6ffffff, 0x42800000},
    {0x3f800000, 0xb3800000, 4096, 0x42800000, 0xb6800000, 0x42800000},
    {0x3f800000, 0xb3b5a7c3, 4096, 0x42800000, 0xb6b5a7c3, 0x42800000},
    {0x3f800000, 0xb37fffff, 4096, 0x42800000, 0xb67fffff, 0x42800000},
    {0x3f800000, 0xb3000000, 4096, 0x42800000, 0xb6000000, 0x42800000},
    {0x3f800000, 0xb335a7c3, 4096, 0x42800000, 0xb635a7c3, 0x42800000},
    {0x3f800000, 0xabffffff, 4096, 0x42800000, 0xaeffffff, 0x42800000},
    {0x3f800000, 0xab800000, 4096, 0x42800000, 0xae800000, 0x42800000},
    {0x3f800000, 0xabb5a7c3, 4096, 0x42800000, 0xaeb5a7c3, 0x42800000},
    {0x3f800000, 0xbfffffff, 65536, 0x3f000030, 0xbf800030, 0x3f000030},
    {0x3f800000, 0xbf800000, 65536, 0x3f800000, 0xbf800000, 0x3f800000},
    {0x3f800000, 0xbfb5a7c3, 65536, 0x3f3462e3, 0xbf800020, 0x3f3462e3},
    {0x3f800000, 0xbf7fffff, 65536, 0x3f800000, 0xbf800000, 0x3f800000},
    {0x3f800000, 0xbf000000, 65536, 0x3ffffe80, 0xbf7ffe80, 0x3ffffe80},
    {0x3f800000, 0xbf35a7c3, 65536, 0x3fb4625c, 0xbf7fff82, 0x3fb4625c},
    {0x3f800000, 0xbdffffff, 65536, 0x40ffe087, 0xbf7fe086, 0x40ffe087},
    {0x3f800000, 0xbd800000, 65536, 0x417f80df, 0xbf7f80df, 0x417f80df},
    {0x3f800000, 0xbdb5a7c3, 65536, 0x41343658, 0xbf7fc10a, 0x41343658},
    {0x3f800000, 0xbc7fffff, 65536, 0x42785bb8, 0xbf785bb7, 0x42785bb8},
    {0x3f800000, 0xbc000000, 65536, 0x42e4f98a, 0xbf64f98a, 0x42e4f98a},
    {0x3f800000, 0xbc35a7c3, 65536, 0x42aa22ea, 0xbf71745c, 0x42aa22ea},
    {0x3f800000, 0xbbffffff, 65536, 0x42e4f98a, 0xbf64f98a, 0x42e4f98a},
    {0x3f800000, 0xbb800000, 65536, 0x43350520, 0xbf350520, 0x43350520},
    {0x3f800000, 0xbbb5a7c3, 65536, 0x431374f4, 0xbf5144a4, 0x431374f4},
    {0x3f800000, 0xbb7fffff, 65536, 0x43350521, 0xbf350520, 0x43350521},
    {0x3f800000, 0xbb000000, 65536, 0x4364f945, 0xbee4f945, 0x4364f945},
    {0x3f800000, 0xbb35a7c3, 65536, 0x4350c764, 0xbf1425cb, 0x4350c764},
    {0x3f800000, 0xb9ffffff, 65536, 0x437e05ee, 0xbdfe05ed, 0x437e05ee},
    {0x3f800000, 0xb9800000, 65536, 0x437f8060, 0xbd7f8060, 0x437f8060},
    {0x3f800000, 0xb9b5a7c3, 65536, 0x437effb7, 0xbdb4f1e7, 0x437effb7},
    {0x3f800000, 0xb4ffffff, 65536, 0x43800000, 0xb8ffffff, 0x43800000},
    {0x3f800000, 0xb4800000, 65536, 0x43800000, 0xb8800000, 0x43800000},
    {0x3f800000, 0xb4b5a7c3, 65536, 0x43800000, 0xb8b5a7c3, 0x43800000},
    {0x3f800000, 0xb47fffff, 65536, 0x43800000, 0xb87fffff, 0x43800000},
    {0x3f800000, 0xb4000000, 65536, 0x43800000, 0xb8000000, 0x43800000},
    {0x3f800000, 0xb435a7c3, 65536, 0x43800000, 0xb835a7c3, 0x43800000},
    {0x3f800000, 0xb3ffffff, 65536, 0x43800000, 0xb7ffffff, 0x43800000},
    {0x3f800000, 0xb3800000, 65536, 0x43800000, 0xb7800000, 0x43800000},
    {0x3f800000, 0xb3b5a7c3, 65536, 0x43800000, 0xb7b5a7c3, 0x43800000},
    {0x3f800000, 0xb37fffff, 65536, 0x43800000, 0xb77fffff, 0x43800000},
    {0x3f800000, 0xb3000000, 65536, 0x43800000, 0xb7000000, 0x43800000},
    {0x3f800000, 0xb335a7c3, 65536, 0x43800000, 0xb735a7c3, 0x43800000},
    {0x3f800000, 0xabffffff, 65536, 0x43800000, 0xafffffff, 0x43800000},
    {0x3f800000, 0xab800000, 65536, 0x43800000, 0xaf800000, 0x43800000},
    {0x3f800000, 0xabb5a7c3, 65536, 0x43800000, 0xafb5a7c3, 0x43800000},
    {0x7f000000, 0xff7fffff, 65536, 0x3f000030, 0xbf800030, 0x00000000},
    {0x7f000000, 0xf3ffffff, 65536, 0x43800000, 0xb87fffff, 0x04000000},
    {0x1e000000, 0x92800001, 65536, 0x43800000, 0xb8000001, 0x65000000},
    {0x14800000, 0x80ffffff, 3, 0x3fddb3d7, 0xac5db3d6, 0x6addb3d7},
    {0x0c000000, 0x80ffffff, 65536, 0x43800000, 0xb87fffff, 0x77000000},
    {0x00800000, 0x80800000, 65536, 0x3f800000, 0xbf800000, 0x7e800000},
};

// Rows of `length` scores for float32_softmax(), the first of them `one`
// and every other `others`: their shares.
struct float32_two {
    uint32_t one;
    uint32_t others;
    size_t length;
    int power;
    uint32_t share;
    uint32_t shares;
};

static const struct float32_two float32_two[] = {
    {0x00000000, 0x00000000, 2, 0, 0x3f000000, 0x3f000000},
    {0x40a00000, 0x40a00000, 2, 0, 0x3f000000, 0x3f000000},
    {0x00000000, 0xb2800000, 2, 0, 0x3f000000, 0x3f000000},
    {0x40a00000, 0x40a00000, 2, 0, 0x3f000000, 0x3f000000},
    {0x00000000, 0xbb311fd4, 2, 0, 0x3f002c48, 0x3effa770},
    {0x40a00000, 0x409fe9dc, 2, 0, 0x3f002c48, 0x3effa770},
    {0x00000000, 0xbeaaaaab, 2, 0, 0x3f152352, 0x3ed5b95c},
    {0x40a00000, 0x40955555, 2, 0, 0x3f152353, 0x3ed5b95a},
    {0x00000000, 0xbf800000, 2, 0, 0x3f3b26a8, 0x3e89b2b1},
    {0x40a00000, 0x40800000, 2, 0, 0x3f3b26a8, 0x3e89b2b1},
    {0x00000000, 0xc0400000, 2, 0, 0x3f73dbe6, 0x3d4241a2},
    {0x40a00000, 0x40000000, 2, 0, 0x3f73dbe6, 0x3d4241a2},
    {0x00000000, 0xc0b170a4, 2, 0, 0x3f7f00f3, 0x3b7f0c88},
    {0x40a00000, 0xbf0b851f, 2, 0, 0x3f7f00f3, 0x3b7f0c89},
    {0x00000000, 0xc13170a4, 2, 0, 0x3f7fff00, 0x37800b00},
    {0x40a00000, 0xc0c2e148, 2, 0, 0x3f7fff00, 0x37800b00},
    {0x00000000, 0xc1a00000, 2, 0, 0x3f800000, 0x31000000},
    {0x40a00000, 0xc1700000, 2, 0, 0x3f800000, 0x31000000},
    {0x00000000, 0xc1b170a4, 2, 0, 0x3f800000, 0x2f800000},
    {0x40a00000, 0xc18970a4, 2, 0, 0x3f800000, 0x2f800000},
    {0x00000000, 0xc1b1851f, 2, 0, 0x3f800000, 0x00000000},
    {0x40a00000, 0xc189851f, 2, 0, 0x3f800000, 0x00000000},
    {0x00000000, 0xc1b80000, 2, 0, 0x3f800000, 0x00000000},
    {0x40a00000, 0xc1900000, 2, 0, 0x3f800000, 0x00000000},
    {0x00000000, 0xc27c0000, 2, 0, 0x3f800000, 0x00000000},
    {0x40a00000, 0xc2680000, 2, 0, 0x3f800000, 0x00000000},
    {0x00000000, 0xc2800000, 2, 0, 0x3f800000, 0x00000000},
    {0x40a00000, 0xc26c0000, 2, 0, 0x3f800000, 0x00000000},
    {0x00000000, 0xc2820000, 2, 0, 0x3f800000, 0x00000000},
    {0x40a00000, 0xc2700000, 2, 0, 0x3f800000, 0x00000000},
    {0x00000000, 0x00000000, 65, 0, 0x3c7c0fc1, 0x3c7c0fc1},
    {0x40a00000, 0x40a00000, 65, 0, 0x3c7c0fc1, 0x3c7c0fc1},
    {0x00000000, 0xb2800000, 65, 0, 0x3c7c0fc1, 0x3c7c0fc1},
    {0x40a00000, 0x40a00000, 65, 0, 0x3c7c0fc1, 0x3c7c0fc1},
    {0x00000000, 0xbb311fd4, 65, 0, 0x3c7cbbb2, 0x3c7c0d11},
    {0x40a00000, 0x409fe9dc, 65, 0, 0x3c7cbbb2, 0x3c7c0d11},
    {0x00000000, 0xbeaaaaab, 65, 0, 0x3caed378, 0x3c7a8964},
    {0x40a00000, 0x40955555, 65, 0, 0x3caed37a, 0x3c7a8964},
    {0x00000000, 0xbf800000, 65, 0, 0x3d26e1cd, 0x3c7591e3},
    {0x40a00000, 0x40800000, 65, 0, 0x3d26e1cd, 0x3c7591e3},
    {0x00000000, 0xc0400000, 65, 0, 0x3e749a6a, 0x3c42d965},
    {0x40a00000, 0x40000000, 65, 0, 0x3e749a6a, 0x3c42d965},
    {0x00000000, 0xc0b170a4, 65, 0, 0x3f4ccaf1, 0x3b4cd43d},
    {0x40a00000, 0xbf0b851f, 65, 0, 0x3f4ccaf0, 0x3b4cd43e},
    {0x00000000, 0xc13170a4, 65, 0, 0x3f7fc00a, 0x377fd704},
    {0x40a00000, 0xc0c2e148, 65, 0, 0x3f7fc00a, 0x377fd704},
    {0x00000000, 0xc1a00000, 65, 0, 0x3f7ffffe, 0x30fffffe},
    {0x40a00000, 0xc1700000, 65, 0, 0x3f7ffffe, 0x30fffffe},
    {0x00000000, 0xc1b170a4, 65, 0, 0x3f800000, 0x2f800000},
    {0x40a00000, 0xc18970a4, 65, 0, 0x3f800000, 0x2f800000},
    {0x00000000, 0xc1b1851f, 65, 0, 0x3f800000, 0x00000000},
    {0x40a00000, 0xc189851f, 65, 0, 0x3f800000, 0x00000000},
    {0x00000000, 0xc1b80000, 65, 0, 0x3f800000, 0x00000000},
    {0x40a00000, 0xc1900000, 65, 0, 0x3f800000, 0x00000000},
    {0x00000000, 0xc27c0000, 65, 0, 0x3f800000, 0x00000000},
    {0x40a00000, 0xc2680000, 65, 0, 0x3f800000, 0x00000000},
    {0x00000000, 0xc2800000, 65, 0, 0x3f800000, 0x00000000},
    {0x40a00000, 0xc26c0000, 65, 0, 0x3f800000, 0x00000000},
    {0x00000000, 0xc2820000, 65, 0, 0x3f800000, 0x00000000},
    {0x40a00000, 0xc2700000, 65, 0, 0x3f800000, 0x00000000},
    {0x00000000, 0x00000000, 4096, 0, 0x39800000, 0x39800000},
    {0x40a00000, 0x40a00000, 4096, 0, 0x39800000, 0x39800000},
    {0x00000000, 0xb2800000, 4096, 0, 0x39800000, 0x39800000},
    {0x40a00000, 0x40a00000, 4096, 0, 0x39800000, 0x39800000},
    {0x00000000, 0xbb311fd4, 4096, 0, 0x398058a9, 0x397ffff5},
    {0x40a00000, 0x409fe9dc, 4096, 0, 0x398058a9, 0x397ffff5},
    {0x00000000, 0xbeaaaaab, 4096, 0, 0x39b29f03, 0x397ff9ac},
    {0x40a00000, 0x40955555, 4096, 0, 0x39b29f05, 0x397ff9ac},
    {0x00000000, 0xbf800000, 4096, 0, 0x3a2de5a7, 0x397fe485},
    {0x40a00000, 0x40800000, 4096, 0, 0x3a2de5a7, 0x397fe485},
    {0x00000000, 0xc0400000, 4096, 0, 0x3b9ff066, 0x397ed00c},
    {0x40a00000, 0x40000000, 4096, 0, 0x3b9ff066, 0x397ed00c},
    {0x00000000, 0xc0b170a4, 4096, 0, 0x3d70f4d2, 0x3970ffc3},
    {0x40a00000, 0xbf0b851f, 4096, 0, 0x3d70f4d1, 0x3970ffc3},
    {0x00000000, 0xc13170a4, 4096, 0, 0x3f70f08e, 0x37710633},
    {0x40a00000, 0xc0c2e148, 4096, 0, 0x3f70f08e, 0x37710633},
    {0x00000000, 0xc1a00000, 4096, 0, 0x3f7fff80, 0x30ffff80},
    {0x40a00000, 0xc1700000, 4096, 0, 0x3f7fff80, 0x30ffff80},
    {0x00000000, 0xc1b170a4, 4096, 0, 0x3f7ffff0, 0x2f7ffff0},
    {0x40a00000, 0xc18970a4, 4096, 0, 0x3f7ffff0, 0x2f7ffff0},
    {0x00000000, 0xc1b1851f, 4096, 0, 0x3f800000, 0x00000000},
    {0x40a00000, 0xc189851f, 4096, 0, 0x3f800000, 0x00000000},
    {0x00000000, 0xc1b80000, 4096, 0, 0x3f800000, 0x00000000},
    {0x40a00000, 0xc1900000, 4096, 0, 0x3f800000, 0x00000000},
    {0x00000000, 0xc27c0000, 4096, 0, 0x3f800000, 0x00000000},
    {0x40a00000, 0xc2680000, 4096, 0, 0x3f800000, 0x00000000},
    {0x00000000, 0xc2800000, 4096, 0, 0x3f800000, 0x00000000},
    {0x40a00000, 0xc26c0000, 4096, 0, 0x3f800000, 0x00000000},
    {0x00000000, 0xc2820000, 4096, 0, 0x3f800000, 0x00000000},
    {0x40a00000, 0xc2700000, 4096, 0, 0x3f800000, 0x00000000},
    {0x00000000, 0x00000000, 65536, 0, 0x37800000, 0x37800000},
    {0x40a00000, 0x40a00000, 65536, 0, 0x37800000, 0x37800000},
    {0x00000000, 0xb2800000, 65536, 0, 0x37800000, 0x37800000},
    {0x40a00000, 0x40a00000, 65536, 0, 0x37800000, 0x37800000},
    {0x00000000, 0xbb311fd4, 65536, 0, 0x378058ae, 0x377fffff},
    {0x40a00000, 0x409fe9dc, 65536, 0, 0x378058ae, 0x377fffff},
    {0x00000000, 0xbeaaaaab, 65536, 0, 0x37b2a327, 0x377fff9b},
    {0x40a00000, 0x40955555, 65536, 0, 0x37b2a329, 0x377fff9b},
    {0x00000000, 0xbf800000, 65536, 0, 0x382df729, 0x377ffe48},
    {0x40a00000, 0x40800000, 65536, 0, 0x382df729, 0x377ffe48},
    {0x00000000, 0xc0400000, 65536, 0, 0x39a0a334, 0x377fecec},
    {0x40a00000, 0x40000000, 65536, 0, 0x39a0a334, 0x377fecec},
    {0x00000000, 0xc0b170a4, 65536, 0, 0x3b7ef675, 0x377f0209},
    {0x40a00000, 0xbf0b851f, 65536, 0, 0x3b7ef674, 0x377f0209},
    {0x00000000, 0xc13170a4, 65536, 0, 0x3efff501, 0x37000600},
    {0x40a00000, 0xc0c2e148, 65536, 0, 0x3efff501, 0x37000600},
    {0x00000000, 0xc1a00000, 65536, 0, 0x3f7ff800, 0x30fff800},
    {0x40a00000, 0xc1700000, 65536, 0, 0x3f7ff800, 0x30fff800},
    {0x00000000, 0xc1b170a4, 65536, 0, 0x3f7fff00, 0x2f7fff00},
    {0x40a00000, 0xc18970a4, 65536, 0, 0x3f7fff00, 0x2f7fff00},
    {0x00000000, 0xc1b1851f, 65536, 0, 0x3f800000, 0x00000000},
    {0x40a00000, 0xc189851f, 65536, 0, 0x3f800000, 0x00000000},
    {0x00000000, 0xc1b80000, 65536, 0, 0x3f800000, 0x00000000},
    {0x40a00000, 0xc1900000, 65536, 0, 0x3f800000, 0x00000000},
    {0x00000000, 0xc27c0000, 65536, 0, 0x3f800000, 0x00000000},
    {0x40a00000, 0xc2680000, 65536, 0, 0x3f800000, 0x00000000},
    {0x00000000, 0xc2800000, 65536, 0, 0x3f800000, 0x00000000},
    {0x40a00000, 0xc26c0000, 65536, 0, 0x3f800000, 0x00000000},
    {0x00000000, 0xc2820000, 65536, 0, 0x3f800000, 0x00000000},
    {0x40a00000, 0xc2700000, 65536, 0, 0x3f800000, 0x00000000},
    {0x53800000, 0x51800000, 2, 0, 0x3f000000, 0x3f000000},
    {0xd8800000, 0x517fffff, 2, 0, 0x00000000, 0x3f800000},
    {0xd8800000, 0x517fffff, 2, -1, 0x00000000, 0x3f800000},
    {0x49800000, 0x497ffff0, 3, 16, 0x3f800000, 0x00000000},
    {0x21800000, 0xa1800000, 3, 64, 0x3f800000, 0x00000000},
    {0x40400000, 0x40000000, 1000, -64, 0x3a83126f, 0x3a83126f},
    {0x32800000, 0xbfd743ba, 2, 0, 0x3f57d7cf, 0x3e20a0c6},
    {0x32800000, 0xbfd7452c, 2, 0, 0x3f57d830, 0x3e209f3e},
    {0x33c00000, 0xbfd740ea, 65, 0, 0x3d9ea924, 0x3c6c2adc},
    {0x33000000, 0xbfd75531, 4096, 0, 0x3aabe841, 0x397fba08},
};

// The way back.

// Floats and gradients for float32_square_back(), and what comes back.
struct float32_backed {
    uint32_t value;
    uint32_t gradient;
    uint32_t back;
};

static const struct float32_backed float32_backed[] = {
    {0x00000000, 0x3f800000, 0x00000000},
    {0x80000000, 0x3f800000, 0x00000000},
    {0x3f800000, 0x00000000, 0x00000000},
    {0x3f800000, 0x80000000, 0x00000000},
    {0x3f800000, 0x3f800000, 0x40000000},
    {0x3f800000, 0xbf800000, 0xc0000000},
    {0xbf800000, 0x40a00000, 0x00000000},
    {0x007fffff, 0x3f800000, 0x00000000},
    {0x3f800000, 0x007fffff, 0x00000000},
    {0x7f800000, 0x3f800000, 0x7f7fffff},
    {0x7fc00000, 0xbf800000, 0xff7fffff},
    {0xff800000, 0x3f800000, 0x00000000},
    {0x3f800000, 0x7f800000, 0x7f7fffff},
    {0x3f800000, 0xffc00000, 0xff7fffff},
    {0x7f7fffff, 0x7f7fffff, 0x7f7fffff},
    {0x00800000, 0x00800000, 0x00000000},
    {0x20000000, 0x1f800000, 0x00800000},
    {0x1f800000, 0x1f800000, 0x00000000},
    {0x1fffffff, 0x1f800000, 0x00000000},
    {0x1fffffff, 0x9fffffff, 0x80fffffe},
    {0x3f800001, 0x3fc00000, 0x40400002},
    {0x3f800003, 0x3fc00000, 0x40400004},
    {0x3f800001, 0xbfc00000, 0xc0400002},
    {0x5f000000, 0x5f800000, 0x7f7fffff},
    {0x5effffff, 0x5f800000, 0x7f7fffff},
    {0x5effffff, 0xdf800001, 0xff7fffff},
    {0x3f000000, 0x40490fdb, 0x40490fdb},
};

// What comes back through the square for floats of the exponent fields
// 1, 64, 127, 190 and 254 and gradients of the fields 1, 63, 127, 191 and
// 254, with the six mantissas of the sums for each and all four pairs of
// signs: in that order of the loops, with the sign of the float in the
// lowest bit of the pair, hashed as the sums are.
static const char float32_swept_backs[] =
    "48908b271c87a6da3e8402e7caef2ec1eeb57d99d45a60fa096320254128ffbd";

// Drawn floats as above, twice `count`: what comes back to the first half
// through the square, with the second half as the gradients.
struct float32_drawn_back {
    uint8_t number;
    size_t count;
    unsigned low;
    unsigned span;
    unsigned zeros;
    const char *backs;
};

static const struct float32_drawn_back float32_drawn_back[] = {
    {1, 4096, 100, 50, 16, "59c0e8c243995fa6ff3abec0080d33e7890f6ed045b2340ccdb0611e5a13c2ed"},
    {2, 4096, 1, 254, 8, "f479692c12f5624f73967e7c9a2a4c6189a474aff04ccbc34a52ffcbf92fdd3c"},
    {3, 4096, 125, 4, 0, "34235f097d266923aebaae0fb74c42dddff45681d171f2fb55de9ddd7874ce99"},
    {4, 4096, 0, 256, 0, "aaa103fe0398c74be0083cc1a66bd303edaa3c7b79832e00ae831da66371d176"},
};

// Vectors for float32_norm_back(). The floats are drawn under `number`
// and the gradients under the number after it. With `normed` set the
// floats are divided by float32_norm(), which gives the scales as well;
// else the floats are passed as they are, with scales that are drawn under
// the second number after `number` like floats of the fields 120 to 129.
struct float32_normed_back {
    uint8_t number;
    size_t rows;
    size_t length;
    unsigned low;
    unsigned span;
    unsigned zeros;
    unsigned gradients_low;
    unsigned gradients_span;
    unsigned gradients_zeros;
    bool normed;
    const char *back;
};

static const struct float32_normed_back float32_normed_back[] = {
    {101, 3, 64, 124, 4, 0, 120, 10, 0, true,
     "43e638b1ec5a0339ea3c9a4eb58d5e472892765b6f2e809421adbee2aa0a25f8"},
    {104, 2, 128, 100, 40, 26, 110, 20, 10, true,
     "f395687c1120472c14e7ec35c0f5e2643ad4aa63e92e3579d9f62c2c8cd4109e"},
    {107, 1, 4096, 120, 8, 5, 125, 4, 0, true,
     "2aef0b25bf4889efec0ca0b1b64047a66c107f68f217f3471c0deed8d9f70fb4"},
    {110, 4, 64, 1, 254, 0, 1, 254, 0, false,
     "dec79527406062dbb636a237e9e0758aababc46c183f4d5982f95f71131d4cb5"},
    {113, 2, 192, 100, 60, 30, 90, 70, 40, false,
     "78299d14affa7ed4c8f2d6f8df1344b06a1109753b9cf7b5e1fc90a93f9976e9"},
    {116, 1, 65536, 110, 30, 0, 120, 12, 0, true,
     "fa915ca5627ca42fe155cd96a66af33efbad4838347f6c0ac339166689d7a725"},
    {119, 5, 1, 120, 10, 0, 120, 10, 0, true,
     "54855d5fe73649a8ad50491b8311cb1ce6425d462805defcfbb209b02e72ac52"},
    {122, 3, 7, 100, 30, 60, 100, 30, 60, false,
     "4415660cf4c8046bd4ecef09892f1a788613476ba4f5fa0d8de4da7f45b0901f"},
    {125, 2, 1000, 0, 256, 0, 0, 256, 0, false,
     "8a318cad0db7bbd484da7341491fc4133c2ff306ff143f4133c4f1e47effd10e"},
    {128, 2, 64, 120, 4, 256, 120, 4, 0, true,
     "3351dd8fcaa76dfd641c75171d72c75476eaffaba68a990b2fb00bfda7a6527a"},
};

// Rows for float32_softmax_back(). The scores are drawn under `number`
// and the gradients under the number after it. With `shared` set the
// scores go through float32_softmax() with the same power and the same
// `causal`; else they are passed as the shares themselves.
struct float32_shared_back {
    uint8_t number;
    size_t rows;
    size_t length;
    int power;
    bool causal;
    unsigned low;
    unsigned span;
    unsigned zeros;
    unsigned gradients_low;
    unsigned gradients_span;
    unsigned gradients_zeros;
    bool shared;
    const char *back;
};

static const struct float32_shared_back float32_shared_back[] = {
    {151, 64, 64, -3, true, 125, 6, 0, 120, 10, 0, true,
     "4b576583d795851c0cdb60f3ae74560055f4c66492d779ff391da25d4fa42f80"},
    {154, 4, 256, 0, false, 120, 10, 0, 110, 30, 10, true,
     "78f2767d1babc87fae6c06c01fcff5b46eb71d2a3bf086888279191f5ca7d13f"},
    {157, 128, 64, -3, true, 100, 50, 20, 1, 254, 0, true,
     "2434e8b1b9e0c889a194b0cb8369afab2dac35f09aa5195cf04b9e8ba3abd753"},
    {160, 3, 1000, 0, false, 127, 4, 0, 125, 4, 0, true,
     "7e58cb9519a1341a992c218094ad6bc34e6b19935cc3ba148431475dab24ba32"},
    {163, 2, 64, 30, false, 130, 20, 0, 120, 10, 0, true,
     "04ca27a031c39f6969bceb9fc3a6361ca472df867ced18fef02573d3916f44a1"},
    {166, 2, 64, -64, false, 100, 80, 0, 100, 80, 0, false,
     "d32ab4825e2d2772eaf3d4245852c7f5282746eb0d9af1a9e9b386806e1e9727"},
    {169, 4, 1, 0, true, 120, 10, 0, 120, 10, 0, true,
     "d570b23c455f4f43c4bf34aa6f2b7628c93dd6178de7cbd32e81aeb879630326"},
    {172, 2, 64, 64, false, 0, 256, 0, 0, 256, 0, false,
     "c5ce6614ee73541ca3916ed41be0511ca27d86401383ac387843509b80f40c5a"},
    {175, 1, 65536, 0, false, 127, 3, 0, 120, 12, 0, true,
     "a511b891dca12914333aa85b9e1b2c9091865ed682c3033786198e6572e16b49"},
    {178, 3, 64, 5, true, 110, 30, 30, 110, 30, 30, false,
     "55bea058e0b4b057b213efc87c97c371ba1eef1f240edc45de97f30712d74391"},
};

// Rows of `length` floats and gradients for both functions: the first
// float is one and its gradient 0x40490fdb, every other float is `others`
// with the gradient `gradients`. What float32_norm_back() writes for the
// first and for the others with the scale one, and what
// float32_softmax_back() writes for them with the power of two nothing.
struct float32_under {
    uint32_t others;
    uint32_t gradients;
    size_t length;
    uint32_t normed;
    uint32_t normed_others;
    uint32_t shared;
    uint32_t shared_others;
};

static const struct float32_under float32_under[] = {
    {0x3fffffff, 0x3f9e3779, 2, 0x3eab6188, 0xc08c15cb, 0xc01e3779, 0xc10c15cb},
    {0x3fffffff, 0xbf9e3779, 2, 0x4033a3aa, 0xbff3e83e, 0x401e3778, 0xc073e83d},
    {0x3f800000, 0x3f9e3779, 2, 0x3f73e83c, 0xbf73e83e, 0xbf9e377a, 0xc0490fdc},
    {0x3f800000, 0xbf9e3779, 2, 0x400c15cc, 0xc00c15cc, 0x3f9e3779, 0xc0490fdb},
    {0x3fb5a7c3, 0x3f9e3779, 2, 0x3f3195e8, 0xc00f3a86, 0xbfe089ce, 0xc0a633cf},
    {0x3fb5a7c3, 0xbf9e3779, 2, 0x401caa61, 0xc00e1d6b, 0x3fe089cf, 0xc06e4844},
    {0x3f7fffff, 0x3f9e3779, 2, 0x3f73e83c, 0xbf73e83a, 0xbf9e377a, 0xc0490fdb},
    {0x3f7fffff, 0xbf9e3779, 2, 0x400c15cc, 0xc00c15cc, 0x3f9e3778, 0xc0490fdb},
    {0x3f000000, 0x3f9e3779, 2, 0x3fa181fd, 0x3e97a272, 0xbf1e3778, 0xbfa181fc},
    {0x3f000000, 0xbf9e3779, 2, 0x3ff09db9, 0xbfeef878, 0x3f1e3778, 0xbff09dba},
    {0x3f35a7c3, 0x3f9e3779, 2, 0x3f90ed68, 0xbe424d20, 0xbf6089cc, 0xbffcbd53},
    {0x3f35a7c3, 0xbf9e3779, 2, 0x40009928, 0xc0028726, 0x3f6089d0, 0xc01ef947},
    {0x3b7fffff, 0x3f9e3779, 2, 0x3fc8c0bf, 0x3f9d6e1a, 0xbb9e3800, 0xbbf48674},
    {0x3b7fffff, 0xbf9e3779, 2, 0x3fc95ef7, 0xbf9f003a, 0x3b9e3800, 0xbc8bee3d},
    {0x3b000000, 0x3f9e3779, 2, 0x3fc8e84d, 0x3f9dd2dd, 0xbb1e3800, 0xbb743759},
    {0x3b000000, 0xbf9e3779, 2, 0x3fc93769, 0xbf9e9bed, 0x3b1e3800, 0xbc0c0205},
    {0x3b35a7c3, 0x3f9e3779, 2, 0x3fc8d7b9, 0x3f9da8a5, 0xbb608800, 0xbbad62b3},
    {0x3b35a7c3, 0xbf9e3779, 2, 0x3fc947fd, 0xbf9ec5fd, 0x3b608800, 0xbc46a697},
    {0x3affffff, 0x3f9e3779, 2, 0x3fc8e84d, 0x3f9dd2dd, 0xbb1e3800, 0xbb743758},
    {0x3affffff, 0xbf9e3779, 2, 0x3fc93769, 0xbf9e9bed, 0x3b1e3800, 0xbc0c0204},
    {0x3a800000, 0x3f9e3779, 2, 0x3fc8fc14, 0x3f9e0530, 0xba9e3800, 0xbaf40fcb},
    {0x3a800000, 0xbf9e3779, 2, 0x3fc923a2, 0xbf9e69b8, 0x3a9e3800, 0xbb8c0be8},
    {0x3ab5a7c3, 0x3f9e3779, 2, 0x3fc8f3ca, 0x3f9df019, 0xbae08800, 0xbb2d3ade},
    {0x3ab5a7c3, 0xbf9e3779, 2, 0x3fc92bec, 0xbf9e7ec5, 0x3ae08800, 0xbbc6ba81},
    {0x327fffff, 0x3f9e3779, 2, 0x3fc90fdb, 0x3f9e3779, 0x00000000, 0xb2f3e83c},
    {0x327fffff, 0xbf9e3779, 2, 0x3fc90fdb, 0xbf9e3779, 0x00000000, 0xb38c15cb},
    {0x32000000, 0x3f9e3779, 2, 0x3fc90fdb, 0x3f9e3779, 0x00000000, 0xb273e83d},
    {0x32000000, 0xbf9e3779, 2, 0x3fc90fdb, 0xbf9e3779, 0x00000000, 0xb30c15cc},
    {0x3235a7c3, 0x3f9e3779, 2, 0x3fc90fdb, 0x3f9e3779, 0x00000000, 0xb2ad1309},
    {0x3235a7c3, 0xbf9e3779, 2, 0x3fc90fdb, 0xbf9e3779, 0x00000000, 0xb346ce6c},
    {0x2dffffff, 0x3f9e3779, 2, 0x3fc90fdb, 0x3f9e3779, 0x00000000, 0xae73e83c},
    {0x2dffffff, 0xbf9e3779, 2, 0x3fc90fdb, 0xbf9e3779, 0x00000000, 0xaf0c15cb},
    {0x2d800000, 0x3f9e3779, 2, 0x3fc90fdb, 0x3f9e3779, 0x00000000, 0xadf3e83d},
    {0x2d800000, 0xbf9e3779, 2, 0x3fc90fdb, 0xbf9e3779, 0x00000000, 0xae8c15cc},
    {0x2db5a7c3, 0x3f9e3779, 2, 0x3fc90fdb, 0x3f9e3779, 0x00000000, 0xae2d1309},
    {0x2db5a7c3, 0xbf9e3779, 2, 0x3fc90fdb, 0xbf9e3779, 0x00000000, 0xaec6ce6c},
    {0x2d7fffff, 0x3f9e3779, 2, 0x3fc90fdb, 0x3f9e3779, 0x00000000, 0xadf3e83c},
    {0x2d7fffff, 0xbf9e3779, 2, 0x3fc90fdb, 0xbf9e3779, 0x00000000, 0xae8c15cb},
    {0x2d000000, 0x3f9e3779, 2, 0x3fc90fdb, 0x3f9e3779, 0x00000000, 0xad73e83d},
    {0x2d000000, 0xbf9e3779, 2, 0x3fc90fdb, 0xbf9e3779, 0x00000000, 0xae0c15cc},
    {0x2d35a7c3, 0x3f9e3779, 2, 0x3fc90fdb, 0x3f9e3779, 0x00000000, 0xadad1309},
    {0x2d35a7c3, 0xbf9e3779, 2, 0x3fc90fdb, 0xbf9e3779, 0x00000000, 0xae46ce6c},
    {0x2cffffff, 0x3f9e3779, 2, 0x3fc90fdb, 0x3f9e3779, 0x00000000, 0xad73e83c},
    {0x2cffffff, 0xbf9e3779, 2, 0x3fc90fdb, 0xbf9e3779, 0x00000000, 0xae0c15cb},
    {0x2c800000, 0x3f9e3779, 2, 0x3fc90fdb, 0x3f9e3779, 0x00000000, 0xacf3e83d},
    {0x2c800000, 0xbf9e3779, 2, 0x3fc90fdb, 0xbf9e3779, 0x00000000, 0xad8c15cc},
    {0x2cb5a7c3, 0x3f9e3779, 2, 0x3fc90fdb, 0x3f9e3779, 0x00000000, 0xad2d1309},
    {0x2cb5a7c3, 0xbf9e3779, 2, 0x3fc90fdb, 0xbf9e3779, 0x00000000, 0xadc6ce6c},
    {0x2c7fffff, 0x3f9e3779, 2, 0x3fc90fdb, 0x3f9e3779, 0x00000000, 0xacf3e83c},
    {0x2c7fffff, 0xbf9e3779, 2, 0x3fc90fdb, 0xbf9e3779, 0x00000000, 0xad8c15cb},
    {0x2c000000, 0x3f9e3779, 2, 0x3fc90fdb, 0x3f9e3779, 0x00000000, 0xac73e83d},
    {0x2c000000, 0xbf9e3779, 2, 0x3fc90fdb, 0xbf9e3779, 0x00000000, 0xad0c15cc},
    {0x2c35a7c3, 0x3f9e3779, 2, 0x3fc90fdb, 0x3f9e3779, 0x00000000, 0xacad1309},
    {0x2c35a7c3, 0xbf9e3779, 2, 0x3fc90fdb, 0xbf9e3779, 0x00000000, 0xad46ce6c},
    {0x21ffffff, 0x3f9e3779, 2, 0x3fc90fdb, 0x3f9e3779, 0x00000000, 0xa273e83c},
    {0x21ffffff, 0xbf9e3779, 2, 0x3fc90fdb, 0xbf9e3779, 0x00000000, 0xa30c15cb},
    {0x21800000, 0x3f9e3779, 2, 0x3fc90fdb, 0x3f9e3779, 0x00000000, 0xa1f3e83d},
    {0x21800000, 0xbf9e3779, 2, 0x3fc90fdb, 0xbf9e3779, 0x00000000, 0xa28c15cc},
    {0x21b5a7c3, 0x3f9e3779, 2, 0x3fc90fdb, 0x3f9e3779, 0x00000000, 0xa22d1309},
    {0x21b5a7c3, 0xbf9e3779, 2, 0x3fc90fdb, 0xbf9e3779, 0x00000000, 0xa2c6ce6c},
    {0x3fffffff, 0x3f9e3779, 64, 0x3f28b404, 0xc06ea9f6, 0xc31bbe9b, 0xc39da66a},
    {0x3fffffff, 0xbf9e3779, 64, 0x40b0d51b, 0x406218f8, 0x431bbe9a, 0x43975deb},
    {0x3f800000, 0x3f9e3779, 64, 0x3ff0189c, 0xbcf3e840, 0xc29bbe9b, 0xc29f8e3c},
    {0x3f800000, 0xbf9e3779, 64, 0x4089e574, 0xbd8c15d0, 0x429bbe9b, 0x4292fd3e},
    {0x3fb5a7c3, 0x3f9e3779, 64, 0x3faecf90, 0xbfa461c9, 0xc2dd07a7, 0xc31f8b8e},
    {0x3fb5a7c3, 0xbf9e3779, 64, 0x409a37b8, 0x3f928c4b, 0x42dd07a7, 0x4316a0ce},
    {0x3f7fffff, 0x3f9e3779, 64, 0x3ff0189d, 0xbcf3e7c0, 0xc29bbe9a, 0xc29f8e3a},
    {0x3f7fffff, 0xbf9e3779, 64, 0x4089e574, 0xbd8c15e0, 0x429bbe9b, 0x4292fd3d},
    {0x3f000000, 0x3f9e3779, 64, 0x401efbf5, 0x3f684726, 0xc21bbe9b, 0xc1a35ddd},
    {0x3f000000, 0xbf9e3779, 64, 0x406cdb42, 0xbf74d824, 0x421bbe9b, 0x418a3be1},
    {0x3f35a7c3, 0x3f9e3779, 64, 0x400ea9b2, 0x3f16acf1, 0xc25d07a7, 0xc2223fda},
    {0x3f35a7c3, 0xbf9e3779, 64, 0x407d2d86, 0xbf288270, 0x425d07a8, 0x42106a5b},
    {0x3b7fffff, 0x3f9e3779, 64, 0x40459dbc, 0x3f9e3095, 0xbe9bbe98, 0xbc0d6bf1},
    {0x3b7fffff, 0xbf9e3779, 64, 0x4046397b, 0xbf9e3d26, 0x3e9bbe98, 0xbc8259e1},
    {0x3b000000, 0x3f9e3779, 64, 0x4045c4ac, 0x3f9e342e, 0xbe1bbea0, 0xbb83b008},
    {0x3b000000, 0xbf9e3779, 64, 0x4046128b, 0xbf9e3a76, 0x3e1bbea0, 0xbc0737d7},
    {0x3b35a7c3, 0x3f9e3779, 64, 0x4045b45a, 0x3f9e32b5, 0xbe5d07a0, 0xbbc0adf0},
    {0x3b35a7c3, 0xbf9e3779, 64, 0x404622dd, 0xbf9e3ba0, 0x3e5d07a0, 0xbc3d00f9},
    {0x3affffff, 0x3f9e3779, 64, 0x4045c4ac, 0x3f9e342e, 0xbe1bbea0, 0xbb83b007},
    {0x3affffff, 0xbf9e3779, 64, 0x4046128b, 0xbf9e3a76, 0x3e1bbea0, 0xbc0737d6},
    {0x3a800000, 0x3f9e3779, 64, 0x4045d824, 0x3f9e35dd, 0xbd9bbea0, 0xbafda427},
    {0x3a800000, 0xbf9e3779, 64, 0x4045ff13, 0xbf9e3901, 0x3d9bbea0, 0xbb89a6d1},
    {0x3ab5a7c3, 0x3f9e3779, 64, 0x4045cffb, 0x3f9e352b, 0xbddd07a0, 0xbb36e07e},
    {0x3ab5a7c3, 0xbf9e3779, 64, 0x4046073d, 0xbf9e39a0, 0x3ddd07a0, 0xbbc1e7b2},
    {0x327fffff, 0x3f9e3779, 64, 0x4045eb9c, 0x3f9e3779, 0xb5a00000, 0xb2f3e846},
    {0x327fffff, 0xbf9e3779, 64, 0x4045eb9c, 0xbf9e3779, 0x35a00000, 0xb38c15c8},
    {0x32000000, 0x3f9e3779, 64, 0x4045eb9c, 0x3f9e3779, 0xb5000000, 0xb273e841},
    {0x32000000, 0xbf9e3779, 64, 0x4045eb9c, 0xbf9e3779, 0x35000000, 0xb30c15cb},
    {0x3235a7c3, 0x3f9e3779, 64, 0x4045eb9c, 0x3f9e3779, 0xb5400000, 0xb2ad130e},
    {0x3235a7c3, 0xbf9e3779, 64, 0x4045eb9c, 0xbf9e3779, 0x35400000, 0xb346ce69},
    {0x2dffffff, 0x3f9e3779, 64, 0x4045eb9c, 0x3f9e3779, 0x00000000, 0xae73e83c},
    {0x2dffffff, 0xbf9e3779, 64, 0x4045eb9c, 0xbf9e3779, 0x00000000, 0xaf0c15cb},
    {0x2d800000, 0x3f9e3779, 64, 0x4045eb9c, 0x3f9e3779, 0x00000000, 0xadf3e83d},
    {0x2d800000, 0xbf9e3779, 64, 0x4045eb9c, 0xbf9e3779, 0x00000000, 0xae8c15cc},
    {0x2db5a7c3, 0x3f9e3779, 64, 0x4045eb9c, 0x3f9e3779, 0x00000000, 0xae2d1309},
    {0x2db5a7c3, 0xbf9e3779, 64, 0x4045eb9c, 0xbf9e3779, 0x00000000, 0xaec6ce6c},
    {0x2d7fffff, 0x3f9e3779, 64, 0x4045eb9c, 0x3f9e3779, 0x00000000, 0xadf3e83c},
    {0x2d7fffff, 0xbf9e3779, 64, 0x4045eb9c, 0xbf9e3779, 0x00000000, 0xae8c15cb},
    {0x2d000000, 0x3f9e3779, 64, 0x4045eb9c, 0x3f9e3779, 0x00000000, 0xad73e83d},
    {0x2d000000, 0xbf9e3779, 64, 0x4045eb9c, 0xbf9e3779, 0x00000000, 0xae0c15cc},
    {0x2d35a7c3, 0x3f9e3779, 64, 0x4045eb9c, 0x3f9e3779, 0x00000000, 0xadad1309},
    {0x2d35a7c3, 0xbf9e3779, 64, 0x4045eb9c, 0xbf9e3779, 0x00000000, 0xae46ce6c},
    {0x2cffffff, 0x3f9e3779, 64, 0x4045eb9c, 0x3f9e3779, 0x00000000, 0xad73e83c},
    {0x2cffffff, 0xbf9e3779, 64, 0x4045eb9c, 0xbf9e3779, 0x00000000, 0xae0c15cb},
    {0x2c800000, 0x3f9e3779, 64, 0x4045eb9c, 0x3f9e3779, 0x00000000, 0xacf3e83d},
    {0x2c800000, 0xbf9e3779, 64, 0x4045eb9c, 0xbf9e3779, 0x00000000, 0xad8c15cc},
    {0x2cb5a7c3, 0x3f9e3779, 64, 0x4045eb9c, 0x3f9e3779, 0x00000000, 0xad2d1309},
    {0x2cb5a7c3, 0xbf9e3779, 64, 0x4045eb9c, 0xbf9e3779, 0x00000000, 0xadc6ce6c},
    {0x2c7fffff, 0x3f9e3779, 64, 0x4045eb9c, 0x3f9e3779, 0x00000000, 0xacf3e83c},
    {0x2c7fffff, 0xbf9e3779, 64, 0x4045eb9c, 0xbf9e3779, 0x00000000, 0xad8c15cb},
    {0x2c000000, 0x3f9e3779, 64, 0x4045eb9c, 0x3f9e3779, 0x00000000, 0xac73e83d},
    {0x2c000000, 0xbf9e3779, 64, 0x4045eb9c, 0xbf9e3779, 0x00000000, 0xad0c15cc},
    {0x2c35a7c3, 0x3f9e3779, 64, 0x4045eb9c, 0x3f9e3779, 0x00000000, 0xacad1309},
    {0x2c35a7c3, 0xbf9e3779, 64, 0x4045eb9c, 0xbf9e3779, 0x00000000, 0xad46ce6c},
    {0x21ffffff, 0x3f9e3779, 64, 0x4045eb9c, 0x3f9e3779, 0x00000000, 0xa273e83c},
    {0x21ffffff, 0xbf9e3779, 64, 0x4045eb9c, 0xbf9e3779, 0x00000000, 0xa30c15cb},
    {0x21800000, 0x3f9e3779, 64, 0x4045eb9c, 0x3f9e3779, 0x00000000, 0xa1f3e83d},
    {0x21800000, 0xbf9e3779, 64, 0x4045eb9c, 0xbf9e3779, 0x00000000, 0xa28c15cc},
    {0x21b5a7c3, 0x3f9e3779, 64, 0x4045eb9c, 0x3f9e3779, 0x00000000, 0xa22d1309},
    {0x21b5a7c3, 0xbf9e3779, 64, 0x4045eb9c, 0xbf9e3779, 0x00000000, 0xa2c6ce6c},
    {0x3fffffff, 0x3f9e3779, 4096, 0x3f2b56d4, 0xc06d588e, 0xc61e2d95, 0xc69e3533},
    {0x3fffffff, 0xbf9e3779, 4096, 0x40b39870, 0x406d264a, 0x461e2d95, 0x469e1c11},
    {0x3f800000, 0x3f9e3779, 4096, 0x3ff3d8fe, 0xb9f3f000, 0xc59e2d96, 0xc59e3cd5},
    {0x3f800000, 0xbf9e3779, 4096, 0x408c0d0a, 0xba8c1400, 0x459e2d96, 0x459e0a91},
    {0x3fb5a7c3, 0x3f9e3779, 4096, 0x3fb18ace, 0xbfa0816f, 0xc5e07bc6, 0xc61f5570},
    {0x3fb5a7c3, 0xbf9e3779, 4096, 0x409ca096, 0x3fa03a19, 0x45e07bc6, 0x461f31c5},
    {0x3f7fffff, 0x3f9e3779, 4096, 0x3ff3d8ff, 0xb9f3d000, 0xc59e2d95, 0xc59e3cd3},
    {0x3f7fffff, 0xbf9e3779, 4096, 0x408c0d0a, 0xba8c1c00, 0x459e2d95, 0x459e0a8f},
    {0x3f000000, 0x3f9e3779, 4096, 0x402177e5, 0x3f6d3f06, 0xc51e2d95, 0xc49e4c12},
    {0x3f000000, 0xbf9e3779, 4096, 0x40708eb0, 0xbf6d7149, 0x451e2d96, 0x449de78b},
    {0x3f35a7c3, 0x3f9e3779, 4096, 0x4010e458, 0x3f1d00a8, 0xc5607bc6, 0xc51f6041},
    {0x3f35a7c3, 0xbf9e3779, 4096, 0x4080911e, 0xbf1d47fe, 0x45607bc6, 0x451f18eb},
    {0x3b7fffff, 0x3f9e3779, 4096, 0x4048b433, 0x3f9e36c2, 0xc19e2d95, 0xbdad6c17},
    {0x3b7fffff, 0xbf9e3779, 4096, 0x40495261, 0xbf9e36f4, 0x419e2d95, 0x3d765044},
    {0x3b000000, 0x3f9e3779, 4096, 0x4048dbbf, 0x3f9e3745, 0xc11e2d95, 0xbcbcaa9d},
    {0x3b000000, 0xbf9e3779, 4096, 0x40492ad5, 0xbf9e375e, 0x411e2d96, 0x3c304560},
    {0x3b35a7c3, 0x3f9e3779, 4096, 0x4048cb2b, 0x3f9e3718, 0xc1607bc5, 0xbd34ecff},
    {0x3b35a7c3, 0xbf9e3779, 4096, 0x40493b69, 0xbf9e373b, 0x41607bc6, 0x3cdb2e07},
    {0x3affffff, 0x3f9e3779, 4096, 0x4048dbbf, 0x3f9e3745, 0xc11e2d95, 0xbcbcaa9c},
    {0x3affffff, 0xbf9e3779, 4096, 0x40492ad5, 0xbf9e375e, 0x411e2d95, 0x3c30455d},
    {0x3a800000, 0x3f9e3779, 4096, 0x4048ef84, 0x3f9e3769, 0xc09e2d96, 0xbbdb27a6},
    {0x3a800000, 0xbf9e3779, 4096, 0x40491710, 0xbf9e3775, 0x409e2d96, 0x3a10be4e},
    {0x3ab5a7c3, 0x3f9e3779, 4096, 0x4048e73b, 0x3f9e375c, 0xc0e07bc6, 0xbc4a8f62},
    {0x3ab5a7c3, 0xbf9e3779, 4096, 0x40491f59, 0xbf9e376e, 0x40e07bc6, 0x3b6f8da2},
    {0x327fffff, 0x3f9e3779, 4096, 0x4049034a, 0x3f9e3779, 0xb89e0000, 0xb2f3eab4},
    {0x327fffff, 0xbf9e3779, 4096, 0x4049034a, 0xbf9e3779, 0x389e0000, 0xb38c152d},
    {0x32000000, 0x3f9e3779, 4096, 0x4049034a, 0x3f9e3779, 0xb81e0000, 0xb273e979},
    {0x32000000, 0xbf9e3779, 4096, 0x4049034a, 0xbf9e3779, 0x381e0000, 0xb30c157d},
    {0x3235a7c3, 0x3f9e3779, 4096, 0x4049034a, 0x3f9e3779, 0xb8600000, 0xb2ad1447},
    {0x3235a7c3, 0xbf9e3779, 4096, 0x4049034a, 0xbf9e3779, 0x38600000, 0xb346cdcd},
    {0x2dffffff, 0x3f9e3779, 4096, 0x4049034a, 0x3f9e3779, 0x00000000, 0xae73e83c},
    {0x2dffffff, 0xbf9e3779, 4096, 0x4049034a, 0xbf9e3779, 0x00000000, 0xaf0c15cb},
    {0x2d800000, 0x3f9e3779, 4096, 0x4049034a, 0x3f9e3779, 0x00000000, 0xadf3e83d},
    {0x2d800000, 0xbf9e3779, 4096, 0x4049034a, 0xbf9e3779, 0x00000000, 0xae8c15cc},
    {0x2db5a7c3, 0x3f9e3779, 4096, 0x4049034a, 0x3f9e3779, 0x00000000, 0xae2d1309},
    {0x2db5a7c3, 0xbf9e3779, 4096, 0x4049034a, 0xbf9e3779, 0x00000000, 0xaec6ce6c},
    {0x2d7fffff, 0x3f9e3779, 4096, 0x4049034a, 0x3f9e3779, 0x00000000, 0xadf3e83c},
    {0x2d7fffff, 0xbf9e3779, 4096, 0x4049034a, 0xbf9e3779, 0x00000000, 0xae8c15cb},
    {0x2d000000, 0x3f9e3779, 4096, 0x4049034a, 0x3f9e3779, 0x00000000, 0xad73e83d},
    {0x2d000000, 0xbf9e3779, 4096, 0x4049034a, 0xbf9e3779, 0x00000000, 0xae0c15cc},
    {0x2d35a7c3, 0x3f9e3779, 4096, 0x4049034a, 0x3f9e3779, 0x00000000, 0xadad1309},
    {0x2d35a7c3, 0xbf9e3779, 4096, 0x4049034a, 0xbf9e3779, 0x00000000, 0xae46ce6c},
    {0x2cffffff, 0x3f9e3779, 4096, 0x4049034a, 0x3f9e3779, 0x00000000, 0xad73e83c},
    {0x2cffffff, 0xbf9e3779, 4096, 0x4049034a, 0xbf9e3779, 0x00000000, 0xae0c15cb},
    {0x2c800000, 0x3f9e3779, 4096, 0x4049034a, 0x3f9e3779, 0x00000000, 0xacf3e83d},
    {0x2c800000, 0xbf9e3779, 4096, 0x4049034a, 0xbf9e3779, 0x00000000, 0xad8c15cc},
    {0x2cb5a7c3, 0x3f9e3779, 4096, 0x4049034a, 0x3f9e3779, 0x00000000, 0xad2d1309},
    {0x2cb5a7c3, 0xbf9e3779, 4096, 0x4049034a, 0xbf9e3779, 0x00000000, 0xadc6ce6c},
    {0x2c7fffff, 0x3f9e3779, 4096, 0x4049034a, 0x3f9e3779, 0x00000000, 0xacf3e83c},
    {0x2c7fffff, 0xbf9e3779, 4096, 0x4049034a, 0xbf9e3779, 0x00000000, 0xad8c15cb},
    {0x2c000000, 0x3f9e3779, 4096, 0x4049034a, 0x3f9e3779, 0x00000000, 0xac73e83d},
    {0x2c000000, 0xbf9e3779, 4096, 0x4049034a, 0xbf9e3779, 0x00000000, 0xad0c15cc},
    {0x2c35a7c3, 0x3f9e3779, 4096, 0x4049034a, 0x3f9e3779, 0x00000000, 0xacad1309},
    {0x2c35a7c3, 0xbf9e3779, 4096, 0x4049034a, 0xbf9e3779, 0x00000000, 0xad46ce6c},
    {0x21ffffff, 0x3f9e3779, 4096, 0x4049034a, 0x3f9e3779, 0x00000000, 0xa273e83c},
    {0x21ffffff, 0xbf9e3779, 4096, 0x4049034a, 0xbf9e3779, 0x00000000, 0xa30c15cb},
    {0x21800000, 0x3f9e3779, 4096, 0x4049034a, 0x3f9e3779, 0x00000000, 0xa1f3e83d},
    {0x21800000, 0xbf9e3779, 4096, 0x4049034a, 0xbf9e3779, 0x00000000, 0xa28c15cc},
    {0x21b5a7c3, 0x3f9e3779, 4096, 0x4049034a, 0x3f9e3779, 0x00000000, 0xa22d1309},
    {0x21b5a7c3, 0xbf9e3779, 4096, 0x4049034a, 0xbf9e3779, 0x00000000, 0xa2c6ce6c},
    {0x3fffffff, 0x3f9e3779, 65536, 0x3f2b60e0, 0xc06d5388, 0xc81e36da, 0xc89e3753},
    {0x3fffffff, 0xbf9e3779, 65536, 0x40b3a2f6, 0x406d5064, 0x481e36da, 0x489e35c1},
    {0x3f800000, 0x3f9e3779, 65536, 0x3ff3e749, 0xb7f40000, 0xc79e36db, 0xc79e37cf},
    {0x3f800000, 0xbf9e3779, 65536, 0x408c1540, 0xb88c0000, 0x479e36db, 0x479e34ab},
    {0x3fb5a7c3, 0x3f9e3779, 65536, 0x3fb19536, 0xbfa072ab, 0xc7e088ee, 0xc81f54a2},
    {0x3fb5a7c3, 0xbf9e3779, 65536, 0x409ca9c4, 0x3fa06e35, 0x47e088ee, 0x481f5267},
    {0x3f7fffff, 0x3f9e3779, 65536, 0x3ff3e74a, 0xb7f20000, 0xc79e36da, 0xc79e37cd},
    {0x3f7fffff, 0xbf9e3779, 65536, 0x408c1540, 0xb88c8000, 0x479e36da, 0x479e34a9},
    {0x3f000000, 0x3f9e3779, 65536, 0x4021815b, 0x3f6d51f2, 0xc71e36db, 0xc69e38c3},
    {0x3f000000, 0xbf9e3779, 65536, 0x40709cc9, 0xbf6d5516, 0x471e36db, 0x469e327b},
    {0x3f35a7c3, 0x3f9e3779, 65536, 0x4010ecd6, 0x3f1d18c3, 0xc76088ee, 0xc71f554f},
    {0x3f35a7c3, 0xbf9e3779, 65536, 0x408098a7, 0xbf1d1d38, 0x476088ee, 0x471f50da},
    {0x3b7fffff, 0x3f9e3779, 65536, 0x4048bff7, 0x3f9e36d9, 0xc39e36da, 0xbf9f2ac2},
    {0x3b7fffff, 0xbf9e3779, 65536, 0x40495e2d, 0xbf9e36dc, 0x439e36da, 0x3f9c0682},
    {0x3b000000, 0x3f9e3779, 65536, 0x4048e784, 0x3f9e3751, 0xc31e36db, 0xbea01eab},
    {0x3b000000, 0xbf9e3779, 65536, 0x404936a0, 0xbf9e3752, 0x431e36da, 0x3e99d62c},
    {0x3b35a7c3, 0x3f9e3779, 65536, 0x4048d6f0, 0x3f9e3728, 0xc36088ee, 0xbf20ae1a},
    {0x3b35a7c3, 0xbf9e3779, 65536, 0x40494734, 0xbf9e372a, 0x436088ee, 0x3f1c38bb},
    {0x3affffff, 0x3f9e3779, 65536, 0x4048e784, 0x3f9e3751, 0xc31e36db, 0xbea01eaa},
    {0x3affffff, 0xbf9e3779, 65536, 0x404936a0, 0xbf9e3752, 0x431e36da, 0x3e99d62b},
    {0x3a800000, 0x3f9e3779, 65536, 0x4048fb4b, 0x3f9e376f, 0xc29e36db, 0xbda2067c},
    {0x3a800000, 0xbf9e3779, 65536, 0x404922d9, 0xbf9e3770, 0x429e36db, 0x3d95757e},
    {0x3ab5a7c3, 0x3f9e3779, 65536, 0x4048f301, 0x3f9e3765, 0xc2e088ee, 0xbe220841},
    {0x3ab5a7c3, 0xbf9e3779, 65536, 0x40492b23, 0xbf9e3766, 0x42e088ee, 0x3e191d81},
    {0x327fffff, 0x3f9e3779, 65536, 0x40490f12, 0x3f9e3779, 0xba9e0000, 0xb2f40fbc},
    {0x327fffff, 0xbf9e3779, 65536, 0x40490f12, 0xbf9e3779, 0x3a9e0000, 0xb38c0beb},
    {0x32000000, 0x3f9e3779, 65536, 0x40490f12, 0x3f9e3779, 0xba1e0000, 0xb273fbfd},
    {0x32000000, 0xbf9e3779, 65536, 0x40490f12, 0xbf9e3779, 0x3a1e0000, 0xb30c10dc},
    {0x3235a7c3, 0x3f9e3779, 65536, 0x40490f12, 0x3f9e3779, 0xba608000, 0xb2ad26f3},
    {0x3235a7c3, 0xbf9e3779, 65536, 0x40490f12, 0xbf9e3779, 0x3a608000, 0xb346c477},
    {0x2dffffff, 0x3f9e3779, 65536, 0x40490f12, 0x3f9e3779, 0xb6000000, 0xae73e84c},
    {0x2dffffff, 0xbf9e3779, 65536, 0x40490f12, 0xbf9e3779, 0x36000000, 0xaf0c15c7},
    {0x2d800000, 0x3f9e3779, 65536, 0x40490f12, 0x3f9e3779, 0x00000000, 0xadf3e83d},
    {0x2d800000, 0xbf9e3779, 65536, 0x40490f12, 0xbf9e3779, 0x00000000, 0xae8c15cc},
    {0x2db5a7c3, 0x3f9e3779, 65536, 0x40490f12, 0x3f9e3779, 0x00000000, 0xae2d1309},
    {0x2db5a7c3, 0xbf9e3779, 65536, 0x40490f12, 0xbf9e3779, 0x00000000, 0xaec6ce6c},
    {0x2d7fffff, 0x3f9e3779, 65536, 0x40490f12, 0x3f9e3779, 0x00000000, 0xadf3e83c},
    {0x2d7fffff, 0xbf9e3779, 65536, 0x40490f12, 0xbf9e3779, 0x00000000, 0xae8c15cb},
    {0x2d000000, 0x3f9e3779, 65536, 0x40490f12, 0x3f9e3779, 0x00000000, 0xad73e83d},
    {0x2d000000, 0xbf9e3779, 65536, 0x40490f12, 0xbf9e3779, 0x00000000, 0xae0c15cc},
    {0x2d35a7c3, 0x3f9e3779, 65536, 0x40490f12, 0x3f9e3779, 0x00000000, 0xadad1309},
    {0x2d35a7c3, 0xbf9e3779, 65536, 0x40490f12, 0xbf9e3779, 0x00000000, 0xae46ce6c},
    {0x2cffffff, 0x3f9e3779, 65536, 0x40490f12, 0x3f9e3779, 0x00000000, 0xad73e83c},
    {0x2cffffff, 0xbf9e3779, 65536, 0x40490f12, 0xbf9e3779, 0x00000000, 0xae0c15cb},
    {0x2c800000, 0x3f9e3779, 65536, 0x40490f12, 0x3f9e3779, 0x00000000, 0xacf3e83d},
    {0x2c800000, 0xbf9e3779, 65536, 0x40490f12, 0xbf9e3779, 0x00000000, 0xad8c15cc},
    {0x2cb5a7c3, 0x3f9e3779, 65536, 0x40490f12, 0x3f9e3779, 0x00000000, 0xad2d1309},
    {0x2cb5a7c3, 0xbf9e3779, 65536, 0x40490f12, 0xbf9e3779, 0x00000000, 0xadc6ce6c},
    {0x2c7fffff, 0x3f9e3779, 65536, 0x40490f12, 0x3f9e3779, 0x00000000, 0xacf3e83c},
    {0x2c7fffff, 0xbf9e3779, 65536, 0x40490f12, 0xbf9e3779, 0x00000000, 0xad8c15cb},
    {0x2c000000, 0x3f9e3779, 65536, 0x40490f12, 0x3f9e3779, 0x00000000, 0xac73e83d},
    {0x2c000000, 0xbf9e3779, 65536, 0x40490f12, 0xbf9e3779, 0x00000000, 0xad0c15cc},
    {0x2c35a7c3, 0x3f9e3779, 65536, 0x40490f12, 0x3f9e3779, 0x00000000, 0xacad1309},
    {0x2c35a7c3, 0xbf9e3779, 65536, 0x40490f12, 0xbf9e3779, 0x00000000, 0xad46ce6c},
    {0x21ffffff, 0x3f9e3779, 65536, 0x40490f12, 0x3f9e3779, 0x00000000, 0xa273e83c},
    {0x21ffffff, 0xbf9e3779, 65536, 0x40490f12, 0xbf9e3779, 0x00000000, 0xa30c15cb},
    {0x21800000, 0x3f9e3779, 65536, 0x40490f12, 0x3f9e3779, 0x00000000, 0xa1f3e83d},
    {0x21800000, 0xbf9e3779, 65536, 0x40490f12, 0xbf9e3779, 0x00000000, 0xa28c15cc},
    {0x21b5a7c3, 0x3f9e3779, 65536, 0x40490f12, 0x3f9e3779, 0x00000000, 0xa22d1309},
    {0x21b5a7c3, 0xbf9e3779, 65536, 0x40490f12, 0xbf9e3779, 0x00000000, 0xa2c6ce6c},
};

// Vectors for the way back of the norm that are made for what the sum of
// their products is: `length` - 3 pairs of the float `normed` with the
// gradient `gradient`, then three pairs of their own, each a float and its
// gradient. `back` is the digest of what float32_norm_back() writes for
// such a vector with the scale one.
struct float32_along {
    size_t length;
    uint32_t normed;
    uint32_t gradient;
    uint32_t others[3][2];
    const char *back;
};

static const struct float32_along float32_along[] = {
    {16385, 0x3fc00000, 0x3faab2ae,
     {{0x3f800000, 0x3a207800}, {0x3f800000, 0x39000001}, {0x3f800000, 0x00000000}},
     "c2af2ae7129e8d5bd38466a286237a26698665219dedfc58bb206535f9437e23"},
    {16385, 0x3fc00000, 0x3ff16741,
     {{0x3f800000, 0x3a5d6000}, {0x3f800000, 0x39000003}, {0x3f800000, 0x00000000}},
     "7cbe37750c07f5136dc44962fa57daf5949cf3c4f73cdce6d5bf327a116703dc"},
    {4, 0x3fc00000, 0x3fc00000,
     {{0x3fc00000, 0xbfc00000}, {0x3fc00000, 0x2d400000}, {0x3f800000, 0x00000000}},
     "480336a289ba2347fec7401c1ef5ef4b87524e7d50258aa3148e7d57f0f25754"},
    {4, 0x3fc00000, 0x32c8a6e3,
     {{0x00000000, 0x7f7fffff}, {0x3f9e3779, 0x32b504f3}, {0x3f800000, 0x00000000}},
     "e1480159e6022cca4fc90e1b427e741ef7751d9cfd786a501c56b729fe1416bd"},
    {4, 0x3fc00000, 0x32c8a6e3,
     {{0x7f7fffff, 0x00000000}, {0x3f9e3779, 0x32b504f3}, {0x3f800000, 0x00000000}},
     "90f56ad2121e063bdd8e7f5b5fd4d0ceab4397aaceab71da7204e1f502379b56"},
};

// The sums of the products of two rows of `length` drawn floats, the
// first under `number` and the second under the number after it, as the
// parts of float32.c have them: a whole number, and the exponent field of
// its unit.
struct float32_model_total {
    uint8_t number;
    size_t length;
    unsigned low;
    unsigned span;
    unsigned zeros;
    unsigned other_low;
    unsigned other_span;
    unsigned other_zeros;
    int64_t sum;
    int field;
};

static const struct float32_model_total float32_model_totals[] = {
    {201, 64, 120, 10, 0, 120, 10, 0, INT64_C(-83169134242), 116},
    {203, 1, 120, 10, 0, 120, 10, 0, INT64_C(-242049650503), 111},
    {205, 300, 1, 254, 0, 1, 254, 0, INT64_C(-234020506984), 347},
    {207, 4096, 100, 40, 20, 100, 40, 20, INT64_C(-219349193130), 138},
    {209, 65536, 126, 2, 0, 126, 2, 0, INT64_C(-7621000704073), 114},
    {211, 64, 0, 256, 100, 0, 256, 100, INT64_C(-383894879562), 265},
    {213, 7, 120, 4, 256, 120, 4, 0, INT64_C(0), -140},
    {215, 64, 120, 10, 0, 120, 10, 0, INT64_C(309200245012), 117},
    {217, 1000, 1, 254, 30, 100, 60, 30, INT64_C(-220691863505), 269},
    {219, 2, 1, 254, 0, 1, 254, 0, INT64_C(133931226562), 213},
    {221, 4096, 90, 76, 0, 90, 76, 0, INT64_C(328426145309), 187},
};

// The float nearest to a whole number over a count, in a unit that is
// given by its exponent field.
struct float32_model_mean {
    int64_t sum;
    size_t count;
    int field;
    uint32_t mean;
};

static const struct float32_model_mean float32_model_means[] = {
    {INT64_C(1), 1, 150, 0x3f800000},
    {INT64_C(-1), 1, 150, 0xbf800000},
    {INT64_C(3), 2, 150, 0x3fc00000},
    {INT64_C(1), 3, 150, 0x3eaaaaab},
    {INT64_C(-5), 7, 153, 0xc0b6db6e},
    {INT64_C(2), 3, -50, 0x00000000},
    {INT64_C(10), 5, 250, 0x72000000},
    {INT64_C(16777217), 2, 150, 0x4b000000},
    {INT64_C(16777219), 2, 150, 0x4b000002},
    {INT64_C(50331651), 3, 150, 0x4b800000},
    {INT64_C(50331657), 3, 150, 0x4b800002},
    {INT64_C(50331652), 3, 150, 0x4b800001},
    {INT64_C(50331650), 3, 150, 0x4b800000},
    {INT64_C(50331658), 3, 150, 0x4b800002},
    {INT64_C(-50331656), 3, 150, 0xcb800001},
    {INT64_C(4611686018427387903), 65536, 120, 0x47800000},
    {INT64_C(-4611686018427387903), 65535, 120, 0xc7800080},
    {INT64_C(2305843009213693953), 1, 150, 0x5e000000},
    {INT64_C(65536), 65536, 150, 0x3f800000},
    {INT64_C(65535), 65536, 150, 0x3f7fff00},
    {INT64_C(1), 65536, 40, 0x00800000},
    {INT64_C(1), 65536, 39, 0x00000000},
    {INT64_C(4611686018427387903), 1, 216, 0x7f7fffff},
    {INT64_C(4611686018427387903), 3, 217, 0x7f2aaaab},
    {INT64_C(12345678901234567), 4097, 90, 0x362f665b},
    {INT64_C(6917529439957942272), 3, 110, 0x4a000000},
    {INT64_C(6917529439957942273), 3, 110, 0x4a000001},
    {INT64_C(-6917529439957942273), 3, 110, 0xca000001},
    {INT64_C(6917530264591663104), 3, 110, 0x4a000002},
    {INT64_C(6917530264591663103), 3, 110, 0x4a000001},
    {INT64_C(4611686293305294848), 65536, 120, 0x47800000},
    {INT64_C(4611686293305294849), 65536, 120, 0x47800001},
    {INT64_C(-4611686293305294849), 65536, 120, 0xc7800001},
    {INT64_C(4611686843061108735), 65536, 120, 0x47800001},
    {INT64_C(6917529439957942274), 3, 110, 0x4a000001},
    {INT64_C(-6917529439957942274), 3, 110, 0xca000001},
    {INT64_C(4611686293305327617), 65536, 120, 0x47800001},
};

// The step.

// One weight with its two means and its gradient, the four numbers of a
// step, and what float32_adam() leaves of the first three.
struct float32_step {
    uint32_t weight;
    uint32_t first;
    uint32_t second;
    uint32_t gradient;
    uint32_t rate;
    uint32_t first_part;
    uint32_t second_part;
    uint32_t floor;
    uint32_t weight_after;
    uint32_t first_after;
    uint32_t second_after;
};

static const struct float32_step float32_steps[] = {
    {0x3f800000, 0x00000000, 0x00000000, 0x3f800000, 0x3a83126f, 0x3dcccccd, 0x3d4ccccd, 0x2b8cbccc,
     0x3f7fe2b1, 0x3dcccccd, 0x3d4ccccd},
    {0x3f800000, 0x00000000, 0x00000000, 0xbf800000, 0x3a83126f, 0x3dcccccd, 0x3d4ccccd, 0x2b8cbccc,
     0x3f800ea8, 0xbdcccccd, 0x3d4ccccd},
    {0x00000000, 0x00000000, 0x00000000, 0x40490fdb, 0x3a83126f, 0x3dcccccd, 0x3d4ccccd, 0x2b8cbccc,
     0xb9ea77ff, 0x3ea0d97c, 0x3efca972},
    {0xbf000000, 0x00000000, 0x00000000, 0x3a83126f, 0x3a83126f, 0x3dcccccd, 0x3d4ccccd, 0x2b8cbccc,
     0xbf001d4f, 0x38d1b718, 0x3356bf97},
    {0x3f800000, 0x3dcccccd, 0x3d4ccccd, 0x00000000, 0x3a83126f, 0x3dcccccd, 0x3d4ccccd, 0x2b8cbccc,
     0x3f7fe4f0, 0x3db851ec, 0x3d428f5c},
    {0x3f800000, 0xbdcccccd, 0x3d4ccccd, 0x80000000, 0x3a83126f, 0x3dcccccd, 0x3d4ccccd, 0x2b8cbccc,
     0x3f800d88, 0xbdb851ec, 0x3d428f5c},
    {0x3f800000, 0x00000000, 0x00000000, 0x00000000, 0x3a83126f, 0x3dcccccd, 0x3d4ccccd, 0x2b8cbccc,
     0x3f800000, 0x00000000, 0x00000000},
    {0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x3a83126f, 0x3dcccccd, 0x3d4ccccd, 0x2b8cbccc,
     0x00000000, 0x00000000, 0x00000000},
    {0x3f800000, 0x3dcccccd, 0xbd4ccccd, 0x00000000, 0x3a83126f, 0x3dcccccd, 0x3d4ccccd, 0x2b8cbccc,
     0xccaba951, 0x3db851ec, 0xbd428f5c},
    {0x3f800000, 0x3dcccccd, 0xc0000000, 0x3f800000, 0x3a83126f, 0x3dcccccd, 0x3d4ccccd, 0x2b8cbccc,
     0xcd3532b9, 0x3e428f5c, 0xbfeccccd},
    {0x3f800000, 0x3f800000, 0x80000000, 0x00000000, 0x3a83126f, 0x3dcccccd, 0x3d4ccccd, 0x2b8cbccc,
     0xce5693a5, 0x3f666666, 0x00000000},
    {0x3f800000, 0x00000000, 0x00000000, 0x7f7fffff, 0x3a83126f, 0x3dcccccd, 0x3d4ccccd, 0x2b8cbccc,
     0xd9ea77fe, 0x7dcccccc, 0x7d4ccccc},
    {0x3f800000, 0x00000000, 0x00000000, 0xff7fffff, 0x3a83126f, 0x3dcccccd, 0x3d4ccccd, 0x2b8cbccc,
     0x59ea77fe, 0xfdcccccc, 0x7d4ccccc},
    {0x7f7fffff, 0xff7fffff, 0x00000000, 0xff7fffff, 0x3a83126f, 0x3dcccccd, 0x3d4ccccd, 0x2b8cbccc,
     0x7f7fffff, 0xff7fffff, 0x7d4ccccc},
    {0x7f7fffff, 0x00000000, 0x7f7fffff, 0x7f7fffff, 0x3a83126f, 0x3dcccccd, 0x3d4ccccd, 0x2b8cbccc,
     0x7f7fffff, 0x7dcccccc, 0x7f7fffff},
    {0x3f800000, 0x00000000, 0x00000000, 0x00800000, 0x3a83126f, 0x3dcccccd, 0x3d4ccccd, 0x2b8cbccc,
     0x3f800000, 0x00000000, 0x00000000},
    {0x3f800000, 0x00800000, 0x00800000, 0x00800000, 0x3a83126f, 0x3dcccccd, 0x3d4ccccd, 0x2b8cbccc,
     0x3f800000, 0x00800000, 0x00800000},
    {0x00800000, 0x00000000, 0x00000000, 0x00ffffff, 0x3a83126f, 0x3dcccccd, 0x3d4ccccd, 0x2b8cbccc,
     0x00800000, 0x00000000, 0x00000000},
    {0x3f800000, 0x007fffff, 0x007fffff, 0x007fffff, 0x3a83126f, 0x3dcccccd, 0x3d4ccccd, 0x2b8cbccc,
     0x3f800000, 0x00000000, 0x00000000},
    {0x3f800000, 0x00000000, 0x00000000, 0x7f800000, 0x3a83126f, 0x3dcccccd, 0x3d4ccccd, 0x2b8cbccc,
     0xd9ea77fe, 0x7dcccccc, 0x7d4ccccc},
    {0x3f800000, 0x7fc00000, 0x7f800000, 0xffc00000, 0x3a83126f, 0x3dcccccd, 0x3d4ccccd, 0x2b8cbccc,
     0xda6bedfc, 0x7f666666, 0x7f7fffff},
    {0xff800000, 0x00000000, 0x00000000, 0x3f800000, 0x3a83126f, 0x3dcccccd, 0x3d4ccccd, 0x2b8cbccc,
     0xff7fffff, 0x3dcccccd, 0x3d4ccccd},
    {0x3f800000, 0x20000000, 0x00800000, 0x20000001, 0x3a83126f, 0x3dcccccd, 0x3d4ccccd, 0x2b8cbccc,
     0x3f800000, 0x20000000, 0x00800000},
    {0x3f7fffff, 0x3e99999a, 0x3db851ec, 0x3f19999a, 0x3a83126f, 0x3dcccccd, 0x3d4ccccd, 0x2b8cbccc,
     0x3f7fbcc6, 0x3ea8f5c3, 0x3dd3f7cf},
    {0x3f800000, 0x3dcccccd, 0x3d4ccccd, 0x3f800000, 0x00000000, 0x3dcccccd, 0x3d4ccccd, 0x2b8cbccc,
     0x3f800000, 0x3e428f5c, 0x3dc7ae14},
    {0x3f800000, 0x3dcccccd, 0x3d4ccccd, 0x3f800000, 0xba83126f, 0x3dcccccd, 0x3d4ccccd, 0x2b8cbccc,
     0x3f8013f0, 0x3e428f5c, 0x3dc7ae14},
    {0x3f800000, 0x3dcccccd, 0x3d4ccccd, 0x40490fdb, 0x3a83126f, 0x3f800000, 0x3f800000, 0x2b8cbccc,
     0x3f7fbe77, 0x40490fdb, 0x411de9e7},
    {0x3f800000, 0x3dcccccd, 0x3d4ccccd, 0x40490fdb, 0x3a83126f, 0x00000000, 0x00000000, 0x2b8cbccc,
     0x3f7fe2b1, 0x3dcccccd, 0x3d4ccccd},
    {0x3f800000, 0x3dcccccd, 0x3d4ccccd, 0x40490fdb, 0x3a83126f, 0x3dcccccd, 0x3d4ccccd, 0x7f7fffff,
     0x3f800000, 0x3eceedf7, 0x3f0a7dae},
    {0x3f800000, 0x3dcccccd, 0x3d4ccccd, 0x40490fdb, 0x3a83126f, 0x3dcccccd, 0x3d4ccccd, 0x00800000,
     0x3f7fdbfd, 0x3eceedf7, 0x3f0a7dae},
    {0x3f800000, 0x00000000, 0x00000000, 0x00800000, 0x7f7fffff, 0x3dcccccd, 0x3d4ccccd, 0x00800000,
     0x3f800000, 0x00000000, 0x00000000},
    {0x3f800000, 0x3dcccccd, 0x3d4ccccd, 0x40490fdb, 0x7f800000, 0x7fc00000, 0xff800000, 0x7f800000,
     0xff7fffff, 0x7f7fffff, 0xff7fffff},
    {0x3f800000, 0x3dcccccd, 0x3d4ccccd, 0x40490fdb, 0x3d800000, 0x3e000000, 0x3d000000, 0x358637bd,
     0x3f732378, 0x3ef5dca8, 0x3eb6b6b4},
    {0x00000000, 0x40002ca6, 0x00000000, 0x40002ca6, 0x3f800000, 0x3dcccccd, 0x00000000, 0x4184b6c6,
     0xbdf73e4f, 0x40002ca6, 0x00000000},
    {0x00000000, 0x4003befa, 0x00000000, 0x4003befa, 0x3f800000, 0x3dcccccd, 0x00000000, 0x4184b73c,
     0xbdfe2121, 0x4003befa, 0x00000000},
    {0x00000000, 0x4000c8f0, 0x00000000, 0x4000c8f0, 0x3f800000, 0x3dcccccd, 0x00000000, 0x4184b808,
     0xbdf8696e, 0x4000c8f0, 0x00000000},
    {0x00000000, 0x4003bdd6, 0x00000000, 0x4003bdd6, 0x3f800000, 0x3dcccccd, 0x00000000, 0x4184d55b,
     0xbdfde54e, 0x4003bdd6, 0x00000000},
    {0x00000000, 0x4000add2, 0x00000000, 0x4000add2, 0x3f800000, 0x3dcccccd, 0x00000000, 0x4184d5ab,
     0xbdf7fdbf, 0x4000add2, 0x00000000},
    {0x00000000, 0x4003efe0, 0x00000000, 0x4003efe0, 0x3f800000, 0x3dcccccd, 0x00000000, 0x4184d5bb,
     0xbdfe4506, 0x4003efe0, 0x00000000},
    {0x00000000, 0x406a1f92, 0x00000000, 0x406a1f92, 0x3f800000, 0x3dcccccd, 0x00000000, 0x4184d56b,
     0xbe619a96, 0x406a1f92, 0x00000000},
    {0x00000000, 0x4035944b, 0x00000000, 0x4035944b, 0x3f800000, 0x3dcccccd, 0x00000000, 0x4184d581,
     0xbe2ef8ac, 0x4035944b, 0x00000000},
    {0x00000000, 0x4044b248, 0x00000000, 0x4044b248, 0x3f800000, 0x3dcccccd, 0x00000000, 0x4184d595,
     0xbe3d89b7, 0x4044b248, 0x00000000},
    {0x00000000, 0x4059583a, 0x00000000, 0x4059583a, 0x3f800000, 0x3dcccccd, 0x00000000, 0x4184f44e,
     0xbe513ee4, 0x4059583a, 0x00000000},
    {0x00000000, 0x404824a9, 0x00000000, 0x404824a9, 0x3f800000, 0x3dcccccd, 0x00000000, 0x4184f45a,
     0xbe40af59, 0x404824a9, 0x00000000},
    {0x00000000, 0x4052eff9, 0x00000000, 0x4052eff9, 0x3f800000, 0x3dcccccd, 0x00000000, 0x4184f474,
     0xbe4b1388, 0x4052eff9, 0x00000000},
};

// Drawn steps. Four times `count` floats are drawn under `number` as
// above, with every exponent field and no zeros made: the weights, their
// first means, their second means and the gradients, one array after
// another. Then the field of a float is `low` plus what it was modulo
// `span`, with the two numbers of its array. With `plain` set the second
// means lose their signs. `after` is the digest of what float32_adam()
// leaves: the weights, the first means, the second means.
struct float32_stepped {
    uint8_t number;
    size_t count;
    unsigned low[4];
    unsigned span[4];
    bool plain;
    uint32_t rate;
    uint32_t first_part;
    uint32_t second_part;
    uint32_t floor;
    const char *after;
};

static const struct float32_stepped float32_stepped[] = {
    {181, 4096, {120, 115, 105, 115}, {8, 10, 20, 10}, true,
     0x3a83126f, 0x3dcccccd, 0x3d4ccccd, 0x2b8cbccc,
     "c3fae7b7a20c38fa0acf4d5f8d81fbba54bd77e38fd5bdb635ccb3244c9bd11a"},
    {182, 4096, {100, 100, 80, 100}, {50, 50, 90, 50}, true,
     0x3d800000, 0x3e000000, 0x3d000000, 0x358637bd,
     "305fbe9ad7f793c080ec72df4990d9a729cc91949e73a4a850d18b3b22f3471a"},
    {183, 4096, {1, 1, 1, 1}, {254, 254, 254, 254}, false,
     0x3a83126f, 0x3dcccccd, 0x3d4ccccd, 0x2b8cbccc,
     "afbd5b56f300efe9b3cd3aa974fd9905208ec24dda87e7c50c6a2c99ae0e06c6"},
    {184, 4096, {0, 0, 0, 0}, {256, 256, 256, 256}, false,
     0xba83126f, 0x3f7fbe77, 0x3a83126f, 0x00800000,
     "92090fd11bb97371ac2e467a82c8dd918a3dbc9a737ed2bfa75af296b6b764cc"},
    {185, 1, {120, 115, 105, 115}, {8, 10, 20, 10}, true,
     0x3a83126f, 0x3dcccccd, 0x3d4ccccd, 0x2b8cbccc,
     "913f9c0cd034627bebfeeb1094ecea85c4b12a779c56b7740b57a9f08f7a30bb"},
};

// The floats nearest to the square roots of floats, and to the quotients
// of two, for the parts of float32.c.
struct float32_model_root {
    uint32_t value;
    uint32_t root;
};

static const struct float32_model_root float32_model_roots[] = {
    {0x40800000, 0x40000000},
    {0x41100000, 0x40400000},
    {0x3e800000, 0x3f000000},
    {0x40000000, 0x3fb504f3},
    {0x3f800000, 0x3f800000},
    {0x3f000000, 0x3f3504f3},
    {0x3f800001, 0x3f800000},
    {0x3f7fffff, 0x3f7fffff},
    {0x3fffffff, 0x3fb504f3},
    {0x3f000001, 0x3f3504f4},
    {0x00800000, 0x20000000},
    {0x00800001, 0x20000000},
    {0x00ffffff, 0x203504f3},
    {0x01000000, 0x203504f3},
    {0x7f7fffff, 0x5f7fffff},
    {0x7effffff, 0x5f3504f3},
    {0x7f000000, 0x5f3504f3},
    {0x7e800001, 0x5f000000},
    {0x4b7fffff, 0x457fffff},
    {0x4a800001, 0x45000000},
    {0x40490fdb, 0x3fe2dfc5},
    {0x00000000, 0x00000000},
    {0x80000000, 0x00000000},
    {0xbf800000, 0x00000000},
    {0xff7fffff, 0x00000000},
    {0x007fffff, 0x00000000},
    {0x400000c5, 0x3fb5057f},
    {0x40000128, 0x3fb505c5},
    {0x4000018b, 0x3fb5060b},
    {0x400010a6, 0x3fb510b9},
    {0x400010e0, 0x3fb510e2},
    {0x4000111a, 0x3fb5110b},
    {0x3f802728, 0x3f801393},
    {0x3f80272a, 0x3f801394},
    {0x3f80272c, 0x3f801395},
    {0x3f80328a, 0x3f801943},
    {0x3f80328c, 0x3f801944},
    {0x3f80328e, 0x3f801945},
};

struct float32_model_quotient {
    uint32_t a;
    uint32_t b;
    uint32_t quotient;
};

static const struct float32_model_quotient float32_model_quotients[] = {
    {0x3f800000, 0x3f800000, 0x3f800000},
    {0x40c00000, 0x40400000, 0x40000000},
    {0x3f800000, 0x40400000, 0x3eaaaaab},
    {0xc0000000, 0x40400000, 0xbf2aaaab},
    {0x3f800000, 0xc0400000, 0xbeaaaaab},
    {0xc0a00000, 0xc0e00000, 0x3f36db6e},
    {0x00000000, 0x3f800000, 0x00000000},
    {0x00000000, 0xff7fffff, 0x00000000},
    {0x7f7fffff, 0x00800000, 0x7f7fffff},
    {0x00800000, 0x7f7fffff, 0x00000000},
    {0x7f7fffff, 0x7f7fffff, 0x3f800000},
    {0x00800000, 0x00800000, 0x3f800000},
    {0x00800000, 0x40000000, 0x00000000},
    {0x00ffffff, 0x40000000, 0x00000000},
    {0x01000000, 0x40000000, 0x00800000},
    {0x7f7fffff, 0x3f000000, 0x7f7fffff},
    {0x7f7fffff, 0x3f7fffff, 0x7f7fffff},
    {0x3f800001, 0x3f7fffff, 0x3f800002},
    {0x3f7fffff, 0x3f800001, 0x3f7ffffd},
    {0x7f000000, 0x3effffff, 0x7f7fffff},
    {0x40002ca6, 0x4184b6c6, 0x3df73e4f},
    {0x4003befa, 0x4184b73c, 0x3dfe2121},
    {0x4000c8f0, 0x4184b808, 0x3df8696e},
    {0x4003bdd6, 0x4184d55b, 0x3dfde54e},
    {0x4000add2, 0x4184d5ab, 0x3df7fdbf},
    {0x4003efe0, 0x4184d5bb, 0x3dfe4506},
    {0x406a1f92, 0x4184d56b, 0x3e619a96},
    {0x4035944b, 0x4184d581, 0x3e2ef8ac},
    {0x4044b248, 0x4184d595, 0x3e3d89b7},
    {0x4059583a, 0x4184f44e, 0x3e513ee4},
    {0x404824a9, 0x4184f45a, 0x3e40af59},
    {0x4052eff9, 0x4184f474, 0x3e4b1388},
    {0x40002ca5, 0x4184b6c6, 0x3df73e4d},
    {0x40002ca7, 0x4184b6c6, 0x3df73e50},
    {0x4003bdd5, 0x4184d55b, 0x3dfde54c},
    {0x4003bdd7, 0x4184d55b, 0x3dfde54f},
    {0x406a1f91, 0x4184d56b, 0x3e619a95},
    {0x406a1f93, 0x4184d56b, 0x3e619a96},
    {0x40595839, 0x4184f44e, 0x3e513ee3},
    {0x4059583b, 0x4184f44e, 0x3e513ee4},
};

#endif
